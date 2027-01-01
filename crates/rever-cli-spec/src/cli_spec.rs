//! Port of `src/shared/cli-spec.ts` — captured calls become a site CLI. Algorithms follow
//! Hybirdss/Hycli (Apache-2.0) src/capture/mod.rs and src/policy.rs: cluster a recording,
//! template dynamic path segments, drop static assets, and keep the name of a
//! secret field but never its value,
//! and classify effect without trusting a caller-supplied label.
//! The fork greekr4/Hycli matched that upstream at the time of the port.
//! Values, cookies, and machine paths are not stored.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;
use rever_core::call_kind::CallKind;
use rever_core::endpoint_path::{id_ending, is_area, is_document, names_a_program, program_ending};
use rever_core::secret_scan::is_sign_in_key;
use rever_core::traffic::{asks_for_a_file, file_ending};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use url::{Url, form_urlencoded};

use crate::messages::Messages;

/// A JavaScript object used as a string-keyed map. Its key order is output:
/// flags are described, exported and sent in it.
pub type Record<V> = IndexMap<String, V>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CliEffect {
    Read,
    Write,
    Unknown,
}

impl CliEffect {
    /// The locale key of its name.
    pub fn text_key(self) -> &'static str {
        match self {
            Self::Read => "effect.read",
            Self::Write => "effect.write",
            Self::Unknown => "effect.unknown",
        }
    }
}

impl fmt::Display for CliEffect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Unknown => "unknown",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CliParamKind {
    String,
    Int,
    Bool,
    Object,
    Array,
    /// Only ever among [`CliParam::types`]: a null says nothing of what a field takes.
    Null,
}

impl fmt::Display for CliParamKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::String => "string",
            Self::Int => "int",
            Self::Bool => "bool",
            Self::Object => "object",
            Self::Array => "array",
            Self::Null => "null",
        })
    }
}

/// A set of types.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Vec<CliParamKind>", into = "Vec<CliParamKind>")]
pub struct Kinds(u8);

impl Kinds {
    pub fn of(kind: CliParamKind) -> Self {
        Self(1 << kind as u8)
    }

    pub(crate) fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    fn is_empty(&self) -> bool {
        self.0 == 0
    }

    pub fn has(self, kind: CliParamKind) -> bool {
        self.0 & Self::of(kind).0 != 0
    }

    pub fn iter(self) -> impl Iterator<Item = CliParamKind> {
        use CliParamKind::{Array, Bool, Int, Null, Object, String};
        [String, Int, Bool, Object, Array, Null]
            .into_iter()
            .filter(move |kind| self.has(*kind))
    }
}

impl From<Vec<CliParamKind>> for Kinds {
    fn from(kinds: Vec<CliParamKind>) -> Self {
        let set = kinds.into_iter().map(Self::of);
        set.fold(Self::default(), Self::with)
    }
}

impl From<Kinds> for Vec<CliParamKind> {
    fn from(kinds: Kinds) -> Self {
        kinds.iter().collect()
    }
}

/// `int`, and `int|null` for a field that was seen as both.
impl fmt::Display for Kinds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<String> = self.iter().map(|kind| kind.to_string()).collect();
        f.write_str(&names.join("|"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliParam {
    /// The type it was first seen with, `string` for a field that was only ever null.
    pub kind: CliParamKind,
    pub required: bool,
    /// Every type it was seen with, when that is more than `kind` says. A Rever before
    /// 0.3.9 goes by `kind` alone.
    #[serde(default, skip_serializing_if = "Kinds::is_empty")]
    pub types: Kinds,
}

impl CliParam {
    pub fn new(kind: CliParamKind, required: bool) -> Self {
        Self {
            kind,
            required,
            types: Kinds::default(),
        }
    }

    /// An optional field that one call sent at `kind`.
    fn seen_as(kind: CliParamKind) -> Self {
        match kind {
            CliParamKind::Null => Self {
                types: Kinds::of(kind),
                ..Self::new(CliParamKind::String, false)
            },
            _ => Self::new(kind, false),
        }
    }

    /// Every type it was seen with.
    pub fn seen(&self) -> Kinds {
        if self.types.is_empty() {
            Kinds::of(self.kind)
        } else {
            self.types
        }
    }

    /// Whether calls sent it with one type only, and that was not null.
    pub fn has_one_type(&self) -> bool {
        self.types.is_empty() && self.kind != CliParamKind::Null
    }

    /// Takes in what another call shows of the same field.
    pub(crate) fn see(&mut self, other: Self) {
        let all = self.seen().with(other.seen());
        if self.seen() == Kinds::of(CliParamKind::Null) {
            self.kind = other.kind;
        }
        self.types = if all == Kinds::of(self.kind) {
            Kinds::default()
        } else {
            all
        };
    }

    /// `text` as the JSON value of a field that was seen with several types: the value it
    /// writes when that is of a type that was seen, and else the text itself when a text
    /// was. Quotes around what would read as another type say that it is a text (`"12"`).
    /// A field that was only ever null takes any type. `None` for a value of no type it
    /// was seen with.
    pub fn json_value(&self, text: &str) -> Option<Value> {
        let any = self.seen() == Kinds::of(CliParamKind::Null);
        let takes = |kind| any || self.seen().has(kind);
        let read = |text: &str| {
            let value: Value = serde_json::from_str(text).ok()?;
            // The JSON reader skips spaces around a value, and a flag with them is text.
            let typed = text.trim() == text && !value.is_string() && takes(value_kind(&value));
            typed.then_some(value)
        };
        // A long row of digits (a card, an id) would go out as another number, so it is the
        // text where a text was seen.
        let digits = text.bytes().all(|b| b.is_ascii_digit() || b == b'-');
        let rounded = |value: &Value| {
            let sent = value.to_string();
            digits && sent != text
        };
        if let Some(value) = read(text)
            && !(takes(CliParamKind::String) && rounded(&value))
        {
            return Some(value);
        }
        let quoted = text
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .filter(|inner| read(inner).is_some());
        takes(CliParamKind::String).then(|| Value::from(quoted.unwrap_or(text)))
    }
}

/// One value read from each row the item selector matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliExtractField {
    pub name: String,
    /// CSS selector relative to the row. Omit to use the row itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// Attribute name. Omit to read the text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attr: Option<String>,
}

/// Fields to pull out of an HTML response instead of returning the page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliExtract {
    pub selector: String,
    /// Default 5. Maximum 20.
    pub limit: u32,
    pub fields: Vec<CliExtractField>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliBody {
    #[serde(
        default,
        deserialize_with = "saved_optional_flags",
        skip_serializing_if = "Option::is_none"
    )]
    pub json: Option<Record<CliParam>>,
    #[serde(
        default,
        deserialize_with = "saved_optional_flags",
        skip_serializing_if = "Option::is_none"
    )]
    pub form: Option<Record<CliParam>>,
}

/// Flags as `JSON.parse` hands them to the TypeScript: whatever order the file
/// has them in, a JavaScript object lists array-index names first.
fn saved_flags<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Record<CliParam>, D::Error> {
    Record::deserialize(deserializer).map(js_key_order)
}

fn saved_optional_flags<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Record<CliParam>>, D::Error> {
    Ok(Option::<Record<CliParam>>::deserialize(deserializer)?.map(js_key_order))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliCommand {
    pub name: String,
    pub desc: String,
    pub method: String,
    pub path: String,
    /// The origin it was captured on, when that is not the [`CliData::base_url`] of its CLI.
    /// It goes there, with nothing of the sign-in of the other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "CallKind::is_call")]
    pub kind: CallKind,
    /// What the capture knows of the messages of a socket or an event stream. `None`
    /// while it knows nothing: a stream hands its text over when it ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub messages: Option<Messages>,
    /// A socket's or a stream's address that answered a plain call too: Socket.IO asks
    /// its address before it opens the socket there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub also_called: bool,
    /// A call sent a multipart form, which no command can build.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub multipart: bool,
    /// The names of the fields of that form, `true` for a file. The capture does not have
    /// every form.
    #[serde(default, skip_serializing_if = "Record::is_empty")]
    pub upload_fields: Record<bool>,
    /// The media types its body was sent as and the JSON types the whole body had, none for
    /// a body that is no JSON. Left out where [`CliCommand::sent_as`] says the same without
    /// it. A form is not listed.
    #[serde(
        default,
        deserialize_with = "saved_body_types",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub body_types: BTreeMap<String, Kinds>,
    pub effect: CliEffect,
    pub evidence_request_ids: Vec<String>,
    #[serde(deserialize_with = "saved_flags")]
    pub params: Record<CliParam>,
    #[serde(deserialize_with = "saved_flags")]
    pub query: Record<CliParam>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<CliBody>,
    pub session_headers: Vec<String>,
    /// Header flags: each goes out as the request header of its name.
    #[serde(
        default,
        deserialize_with = "saved_flags",
        skip_serializing_if = "Record::is_empty"
    )]
    pub headers: Record<CliParam>,
    /// Headers every call sends with a fixed value. Only `x-requested-with:
    /// XMLHttpRequest` is ever kept: not a secret, and some servers require it.
    #[serde(
        default,
        deserialize_with = "fixed_headers",
        skip_serializing_if = "Record::is_empty"
    )]
    pub fixed_headers: Record<String>,
    pub response_pointers: Vec<String>,
    /// Saved once. Later runs return these fields instead of the raw page.
    #[serde(
        default,
        deserialize_with = "saved_extract",
        skip_serializing_if = "Option::is_none"
    )]
    pub extract: Option<CliExtract>,
}

impl CliCommand {
    /// Where its requests go in a CLI of `base_url`.
    pub fn base_url<'a>(&'a self, base_url: &'a str) -> &'a str {
        self.origin.as_deref().unwrap_or(base_url)
    }

    /// Whether a request to it gets an answer that ends.
    pub fn answers(&self) -> bool {
        !self.kind.is_open_ended() || self.also_called
    }

    /// Whether a multipart form is the only body it was seen to take: no field of a JSON
    /// body or of a plain form is known.
    pub fn multipart_only(&self) -> bool {
        let fields = [json_fields(self), form_fields(self)];
        self.multipart && fields.into_iter().flatten().all(Record::is_empty)
    }

    /// The media types its body was sent as, beside a form, and the JSON types that body
    /// had. JSON fields of which no media type is known went as `application/json`.
    pub fn sent_as(&self) -> BTreeMap<String, Kinds> {
        let mut types = self.body_types.clone();
        let fields = json_fields(self).is_some_and(|fields| !fields.is_empty());
        if fields && !types.values().any(|kinds| kinds.has(CliParamKind::Object)) {
            let kinds = types.entry(JSON.to_owned()).or_default();
            *kinds = kinds.with(Kinds::of(CliParamKind::Object));
        }
        types
    }

    /// Keeps `types` as its [`CliCommand::body_types`], unless they say nothing new.
    pub(crate) fn set_body_types(&mut self, types: BTreeMap<String, Kinds>) {
        self.body_types = BTreeMap::new();
        if self.sent_as() != types {
            self.body_types = types;
        }
    }

    /// The content type a body of `kind` goes out with. For JSON it is the one the pages
    /// sent, and `application/json` when that is one of several.
    pub fn content_type(&self, kind: BodyKind) -> &str {
        let mut sent = self
            .body_types
            .iter()
            .filter(|(_, kinds)| kinds.has(CliParamKind::Object))
            .map(|(media, _)| media.as_str());
        match kind {
            BodyKind::Form => FORM,
            BodyKind::Json if sent.clone().any(|media| media == JSON) => JSON,
            BodyKind::Json => sent.next().unwrap_or(JSON),
        }
    }
}

const JSON: &str = "application/json";
const FORM: &str = "application/x-www-form-urlencoded";

/// The media type a `Content-Type` names, in lower case and without its parameters. `None`
/// for one that is no `type/subtype` of plain characters: it goes into a script and a
/// request line.
fn media_type(content_type: &str) -> Option<String> {
    let media = content_type.split(';').next()?.trim().to_ascii_lowercase();
    let plain = |part: &str| {
        (1..=80).contains(&part.len())
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
    };
    let (top, sub) = media.split_once('/')?;
    (plain(top) && plain(sub)).then_some(media)
}

fn saved_body_types<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, Kinds>, D::Error> {
    let mut saved = BTreeMap::<String, Kinds>::deserialize(deserializer)?;
    saved.retain(|media, _| media_type(media).as_ref() == Some(media));
    Ok(saved)
}

/// The header a browser library adds to an XHR, and the one value kept for it.
pub const REQUESTED_WITH: &str = "x-requested-with";
pub const XHR: &str = "XMLHttpRequest";

/// The captured `value` of a header named `name` is the library's own XHR mark.
fn xhr_mark(name: &str, value: &str) -> bool {
    name.eq_ignore_ascii_case(REQUESTED_WITH) && value.trim().eq_ignore_ascii_case(XHR)
}

/// A saved or edited file keeps only the XHR mark as a fixed header: nothing else
/// (a cookie, a token) can be made to go out on every call this way.
fn fixed_headers<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Record<String>, D::Error> {
    let saved = Option::<Record<String>>::deserialize(deserializer)?.unwrap_or_default();
    Ok(saved
        .iter()
        .any(|(name, value)| xhr_mark(name, value))
        .then(|| (REQUESTED_WITH.to_owned(), XHR.to_owned()))
        .into_iter()
        .collect())
}

/// A saved command whose extract is broken still loads, without the extract:
/// what the TypeScript callers get by passing every loaded command through
/// `attachExtract`.
fn saved_extract<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<CliExtract>, D::Error> {
    let raw = Value::deserialize(deserializer)?;
    Ok(parse_extract(&raw).ok().flatten())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliData {
    pub site: String,
    pub title: String,
    pub base_url: String,
    pub commands: Vec<CliCommand>,
    pub writes: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapturedCall {
    pub request_id: String,
    pub method: String,
    /// A socket's is its HTTP address ([`rever_core::call_kind::http_address`]).
    pub url: String,
    #[serde(default, skip_serializing_if = "CallKind::is_call")]
    pub kind: CallKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The app held it and answered 204 itself. The site never saw it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub held: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_headers: Option<Record<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_post_data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompileOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Default 20. Values below 1 or above 100 become 20.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
    /// Command name per requestId, e.g. { "123.4": "search" }. Slugged; empty falls back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names: Option<Record<String>>,
}

pub const WRITES_DISABLED: &str = "writes disabled for this CLI";
pub const OUTCOME_UNKNOWN: &str = "action_outcome_unknown";

const STATIC_EXT: &[&str] = &[
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ico", ".map",
    ".otf", ".ttf", ".eot", ".wasm", ".webp", ".avif", ".mp4",
];

/// Next.js build output and dev server tooling a page fetches. `/_next/data/` is not
/// among them: it is the page data. Matched anywhere in the path, so a `basePath`
/// before them counts too.
const STATIC_PATHS: &[&str] = &["/_next/static/", "/__nextjs_", "/_next/webpack-hmr"];

const DROPPED_TYPES: &[&str] = &[
    "script",
    "stylesheet",
    "image",
    "font",
    "media",
    "texttrack",
    "manifest",
];

const CHANGES: &[&str] = &[
    "add",
    "edit",
    "change",
    "toggle",
    "commit",
    "upsert",
    "redeem",
    "confirm",
    "authorize",
    "login",
    "signin",
    "logout",
    "logoff",
    "signout",
    "delete",
    "remove",
    "destroy",
    "erase",
    "purge",
    "drop",
    "create",
    "insert",
    "update",
    "patch",
    "submit",
    "send",
    "publish",
    "unpublish",
    "upload",
    "transfer",
    "purchase",
    "checkout",
    "pay",
    "vote",
    "like",
    "unlike",
    "follow",
    "unfollow",
    "subscribe",
    "unsubscribe",
    "revoke",
    "reset",
    "activate",
    "deactivate",
    "enable",
    "disable",
    "execute",
    "trigger",
    "accept",
    "reject",
    "approve",
    "invite",
    "cancel",
    "terminate",
    "stop",
    "restart",
    "save",
    "markread",
    "markseen",
    "increment",
    // The words the scan's write fence holds back that the list above lacked.
    "signoff",
    "withdraw",
    "deauth",
    "unauth",
];

/// More words that can name a change. Each of them names reads too, so an export counts some of
/// them beside a thing ([`PART_VERBS`]) and the others not. A check counts all of them, since it
/// sends on its own ([`effect_of`]).
const MAY_CHANGE: &[&str] = &[
    "clear",
    "archive",
    "unarchive",
    "restore",
    "join",
    "leave",
    "start",
    "run",
    "rerun",
    "retry",
    "sync",
    "import",
    "claim",
    "mark",
    "unmark",
    "dismiss",
    "block",
    "unblock",
    "mute",
    "unmute",
    "pin",
    "unpin",
    "star",
    "unstar",
    "close",
    "reopen",
    "lock",
    "unlock",
    "set",
    "unset",
    "assign",
    "unassign",
    "apply",
    "grant",
    "deny",
    "decline",
    "ban",
    "unban",
    "kick",
    "kill",
    "abort",
    "pause",
    "resume",
    "suspend",
    "finish",
    "complete",
    "acknowledge",
    "ack",
    "snooze",
    "hide",
    "unhide",
    "move",
    "rename",
    "merge",
    "clone",
    "duplicate",
    "undo",
    "revert",
    "rollback",
    "flush",
    "wipe",
    "trash",
    "empty",
    "refresh",
    "renew",
    "rotate",
    "generate",
    "regenerate",
    "rebuild",
    "reindex",
    "resend",
    "refund",
    "charge",
    "buy",
    "reserve",
    "release",
    "register",
    "signup",
    "enroll",
    "verify",
    "connect",
    "disconnect",
    "attach",
    "detach",
    "link",
    "unlink",
    "share",
    "unshare",
    "upvote",
    "downvote",
    "unfavorite",
    "optin",
    "optout",
    "install",
    "uninstall",
    "deploy",
    "reboot",
    "shutdown",
];

/// The [`CHANGES`] words that take something away and stay clear when they are written
/// together with another word ([`joined_change`]). The others do not, since usual names hold
/// them by chance: `address`, `createdat`, `dispatch`, `camerasettings` (erase), `logoffset`.
const CLEAR_CHANGES: &[&str] = &[
    "delete",
    "remove",
    "destroy",
    "purge",
    "revoke",
    "terminate",
    "cancel",
    "deactivate",
    "unsubscribe",
    "unfollow",
    "unpublish",
    "logout",
    "signout",
];

const SECRET_WORDS: &[&str] = &[
    "tokens",
    "cookies",
    "session",
    "auth",
    "token",
    "authtoken",
    "csrf",
    "xsrf",
    "credential",
    "credentials",
    "password",
    "passwd",
    "authorization",
    "cookie",
    "setcookie",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "csrftoken",
    "xsrftoken",
    "apikey",
    "secret",
    "clientsecret",
    "sessiontoken",
    "sessionid",
    "bearer",
];

fn fixed_regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("fixed pattern compiles")
}

// `(?-u:\b)` and the spelled-out class keep JavaScript's meaning of `\b` and `\s`:
// the regex crate's `\b` counts non-ASCII letters as word characters, and its
// `\s` has U+0085 but not U+FEFF.
static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    fixed_regex(
        r"(?-u:\b)Bearer[\t\n\x0B\x0C\r \u{A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}]+[A-Za-z0-9._~+/-]{8,}=*",
    )
});
static JWT_RE: LazyLock<Regex> =
    LazyLock::new(|| fixed_regex(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"));
static MUTATION_RE: LazyLock<Regex> = LazyLock::new(|| fixed_regex(r"(?-u:\b)mutation(?-u:\b)"));
/// The endings that make a state or a thing of a [`CLEAR_CHANGES`] word: the English ones, with
/// the field names `deletedat`, `deletedby` and `deletedon`, and the Spanish, Portuguese and
/// Italian ones of `cancel`, the one word of the list that these languages have too.
static ENDING_RE: LazyLock<Regex> = LazyLock::new(|| {
    fixed_regex(concat!(
        r"^l?(?:e?d(?:at|by|on)?|e?rs?|e?s|ing|able|ations?|ments?",
        r"|ad[oa]s?|at[aeio]|amentos?|acao|acoes|aci(?:on(?:es)?)?|azion[ei])$",
    ))
});
/// Names of things that a verb beside them changes, each also with an `s`.
const THINGS: &str = "account|basket|cart|comment|customer|file|item|member|order|password\
    |product|profile|session|trash|user|wishlist";
/// More of them, for a verb that is a part of a path ([`verb_beside_a_thing`]) or that takes them
/// away ([`taken_in`]).
const MORE_THINGS: &str = "alert|cache|conversation|device|draft|favou?rite|message\
    |notification|playlist|queue|task|todo|watchlist";
/// The things that a [`PAIR_VERBS`] verb changes when they follow it to the end of a word, as in
/// `clearcartitems` and `additemtocart`. Behind `createuserid` and `resetpasswordtoken` stands a
/// field.
static THINGS_RE: LazyLock<Regex> =
    LazyLock::new(|| fixed_regex(&format!(r"^(?:(?:to)?(?:bag|{THINGS})s?)+$")));
/// The end of a part of a path that names a thing ([`verb_beside_a_thing`]), its words with a `-`
/// between them: `shopping-cart`, `shoppingcart`, `search-history`. Other words end like the last
/// four (`catalog`, `cabin`), and `/bags/clear` has the clear bags of a shop.
static NAMED_THING_RE: LazyLock<Regex> = LazyLock::new(|| {
    fixed_regex(&format!(
        "(?:{THINGS}|{MORE_THINGS})s?$|(?:history|inbox|recyclebin|trashbin)$\
         |(?:^|-)(?:bag|bin|chats?|logs?)$",
    ))
});
/// A name without its separators that takes a thing away ([`TAKING_VERBS`]) and says nothing else:
/// `clearhistory`, `cacheclear`. No bag, since in a shop `clear-bags` are goods, and no
/// `cart-empty`, which is a state.
static TAKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    let things =
        format!("(?:(?:{THINGS}|{MORE_THINGS}|chat|log)s?|history|inbox|recyclebin|trashbin)+");
    fixed_regex(&format!(
        "^(?:clear|empty|erase|wipe)(?:all|shopping)?{things}$\
         |^{things}(?:clear|erase|wipe)(?:all)?$",
    ))
});
/// A part of a path, in lower case and with a `_` before its inner capitals, that deletes by `del`
/// ([`del_in_path`]) wherever it stands: `del_ok`, `comment_del`, `del-item`. With other words
/// around it `del` is Spanish and Italian (`costa-del-sol`, `mapa_del_sitio`), or an airport
/// (`bom-del`).
static DEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    let things = format!("(?:(?:{THINGS}|{MORE_THINGS})s?[-_]?)+");
    fixed_regex(&format!(
        "(?:^|[-_])del[-_]?(?:ok|all|act(?:ion)?|confirm|exec?|proc(?:ess)?)$\
         |^del[-_]{things}$|^{things}[-_]del$",
    ))
});
/// The same of a part that has the ending of a program or an id, where these are names of other
/// things without: `del.php`, `/deluser/7`, `/article/del?id=7`.
static DEL_OF_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    let things = format!("(?:(?:{THINGS}|{MORE_THINGS})s?_?)+");
    fixed_regex(&format!(
        "(?:^|!)(?:do)?del$|^del{things}$|^{things}del$|_del_{things}$"
    ))
});
/// The same of names that an id in the query says nothing about: `del_post.php`, `/del_post/7` and
/// `boardDelPro.jsp`, but `/brands/del_monte?store_id=3`.
static MAY_DEL_RE: LazyLock<Regex> =
    LazyLock::new(|| fixed_regex(r"(?:^|!)(?:do)?del_|_del(?:_(?:pro|save))?$"));
/// What an earlier step of a macro fills in, as in `{{login}}` and `{{ found.id }}`.
static STEP_VALUE_RE: LazyLock<Regex> =
    LazyLock::new(|| fixed_regex(r"\{\{\s*[A-Za-z0-9_.-]+\s*\}\}"));
static PLACEHOLDER_RE: LazyLock<Regex> = LazyLock::new(|| fixed_regex(r"\{([^}]+)\}"));

/// JavaScript's whitespace set (`String.prototype.trim`).
fn is_js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

fn js_trim(text: &str) -> &str {
    text.trim_matches(is_js_space)
}

/// JavaScript's `string.length`.
fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// JavaScript's `text.slice(0, units)`. A surrogate pair split by the cut is
/// left out whole, since a Rust string can't hold the lone half.
fn utf16_prefix(text: &str, units: usize) -> &str {
    let mut seen = 0;
    let end = text
        .char_indices()
        .find(|(_, c)| {
            seen += c.len_utf16();
            seen > units
        })
        .map_or(text.len(), |(at, _)| at);
    text.get(..end).unwrap_or(text)
}

fn has_control(text: &str) -> bool {
    text.chars().any(|c| c <= '\u{1f}')
}

fn non_empty(text: &Option<String>) -> Option<&str> {
    text.as_deref().filter(|text| !text.is_empty())
}

/// `decodeURIComponent`: None where JavaScript throws, on a `%` without two hex
/// digits or on escapes that are not UTF-8.
pub fn decode_uri_component(text: &str) -> Option<String> {
    let hex = |byte: Option<u8>| byte.and_then(|b| (b as char).to_digit(16));
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let (high, low) = (hex(bytes.next())?, hex(bytes.next())?);
            out.push((high * 16 + low) as u8);
        } else {
            out.push(byte);
        }
    }
    String::from_utf8(out).ok()
}

/// `url.pathname`. The URL standard, and so Node and Chromium, writes a "^" in
/// a hierarchical path as "%5E"; the url crate leaves it as it is.
fn pathname(url: &Url) -> String {
    if url.cannot_be_a_base() {
        url.path().to_owned()
    } else {
        url.path().replace('^', "%5E")
    }
}

/// `encodeURIComponent`.
fn encode_uri_component(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The key as an array index (a canonical integer below 2^32 - 1), if it is one.
fn array_index(key: &str) -> Option<u32> {
    let canonical =
        key == "0" || (!key.starts_with('0') && key.bytes().all(|b| b.is_ascii_digit()));
    key.parse::<u32>()
        .ok()
        .filter(|n| canonical && *n != u32::MAX)
}

/// The order a JavaScript object lists its keys in: array indices ascending,
/// then the other keys in insertion order.
fn js_key_order<V>(mut map: Record<V>) -> Record<V> {
    // Stable, so keys that are not indices keep their insertion order.
    map.sort_by(|a, _, b, _| {
        let rank = |key: &str| array_index(key).map_or((1, 0), |index| (0, index));
        rank(a).cmp(&rank(b))
    });
    map
}

/// The shortest digits that read back as `value`, and the power of ten of the
/// first one. None for an infinity.
fn shortest_digits(value: f64) -> Option<(String, i32)> {
    let parts = |text: String| -> Option<(String, i32)> {
        let (mantissa, exponent) = text.split_once('e')?;
        Some((mantissa.replace('.', ""), exponent.parse().ok()?))
    };
    let (digits, exponent) = parts(format!("{value:e}"))?;
    // Where two digit strings of that length are equally near, `{:e}` takes the
    // upper one and JavaScript the one ending in an even digit. A tie shows as an
    // exact expansion one digit longer that ends in 5; 767 digits hold any double.
    let (exact, exact_exponent) = parts(format!("{value:.766e}"))?;
    let exact = exact.trim_end_matches('0');
    if exact.len() == digits.len() + 1 && exact.ends_with('5') {
        let (head, last) = exact
            .get(..digits.len())?
            .split_at_checked(digits.len() - 1)?;
        let last = last.parse::<u8>().ok()?;
        // An odd 9 would carry into a shorter string, which `{:e}` would have found.
        if last != 9 {
            let even = format!("{head}{}", last + last % 2);
            let shift = exact_exponent - (digits.len() as i32 - 1);
            if format!("{even}e{shift}").parse() == Ok(value) {
                return Some((even, exact_exponent));
            }
        }
    }
    Some((digits, exponent))
}

/// `String(number)`.
fn js_number(value: f64) -> String {
    if value == 0.0 {
        return "0".to_owned();
    }
    let sign = if value < 0.0 { "-" } else { "" };
    let Some((digits, exponent)) = shortest_digits(value.abs()) else {
        // Only an out-of-range JSON number gets here.
        return format!("{sign}Infinity");
    };
    let k = digits.len() as i32;
    let n = exponent + 1;
    let body = if k <= n && n <= 21 {
        format!("{digits}{}", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        let (whole, fraction) = digits.split_at(n as usize);
        format!("{whole}.{fraction}")
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", "0".repeat(-n as usize))
    } else {
        let (first, rest) = digits.split_at(1);
        let point = if rest.is_empty() { "" } else { "." };
        let exponent_sign = if n > 0 { '+' } else { '-' };
        format!("{first}{point}{rest}e{exponent_sign}{}", (n - 1).abs())
    };
    format!("{sign}{body}")
}

/// `JSON.parse(text)` when it yields a plain object: the top-level entries in
/// JavaScript's key order, each value still as its source text.
fn json_object(text: &str) -> Option<Record<Box<RawValue>>> {
    serde_json::from_str(text).ok().map(js_key_order)
}

/// The kind of a JSON body field: the type the capture held, whatever its text reads
/// as. A quoted `"7"` is a string and every JSON number is an int flag.
fn json_kind(raw: &RawValue) -> CliParamKind {
    match raw.get().as_bytes().first() {
        Some(b't' | b'f') => CliParamKind::Bool,
        Some(b'{') => CliParamKind::Object,
        Some(b'[') => CliParamKind::Array,
        Some(b'-' | b'0'..=b'9') => CliParamKind::Int,
        Some(b'n') => CliParamKind::Null,
        _ => CliParamKind::String,
    }
}

/// [`json_kind`] of a value that was read.
fn value_kind(value: &Value) -> CliParamKind {
    match value {
        Value::Null => CliParamKind::Null,
        Value::Bool(_) => CliParamKind::Bool,
        Value::Number(_) => CliParamKind::Int,
        Value::String(_) => CliParamKind::String,
        Value::Array(_) => CliParamKind::Array,
        Value::Object(_) => CliParamKind::Object,
    }
}

/// `String(value)` for a JSON scalar. None for null, objects and arrays.
fn json_scalar_text(raw: &RawValue) -> Option<String> {
    let text = raw.get();
    match text.as_bytes().first()? {
        b'n' | b'{' | b'[' => None,
        // shortcut: a string holding a lone surrogate escape reads as empty, since Rust
        // can't hold it; upgrade if such values ever need to show in the panel.
        b'"' => Some(serde_json::from_str(text).unwrap_or_default()),
        b't' | b'f' => Some(text.to_owned()),
        _ => text.parse().ok().map(js_number),
    }
}

/// The [`CHANGES`] words that name a form page even after a path parameter. See
/// [`page_path`].
// create: `/projects/{id0}/tasks/create` is the form for a new child of the object.
// edit: `/posts/{id0}/edit` is the edit form of the object.
// update: `/users/{id0}/update` is an older name of that edit form.
const ID_PAGE_WORDS: &[&str] = &["create", "edit", "update"];

/// The [`CHANGES`] words that name a form page only when no path parameter comes before
/// them. See [`page_path`].
// add: `/cart/{id0}/add` puts the object in a list, while `/cart/add` is the form.
// save: `/posts/{id0}/save` keeps the object, while `/drafts/save` is the form.
const PLAIN_PAGE_WORDS: &[&str] = &["add", "save"];

/// The [`CHANGES`] words that name a form page only when the site's router fetched the
/// path as a page ([`routed`]). The act needs what no page load carries: a name and a
/// password, a new value, a file, a payment. A script's own GET of such a path can act:
/// `fetch('/api/cart/checkout')` orders the cart of the session.
const ROUTED_PAGE_WORDS: &[&str] = &["login", "signin", "change", "upload", "checkout"];

/// The query names that tell a page the router fetched nothing to do, in lower case and
/// without separators: the router's own mark (`_rsc`), and the address to go back to.
const PAGE_QUERY: &[&str] = &[
    "rsc",
    "next",
    "continue",
    "redirect",
    "redirectto",
    "redirecturi",
    "redirecturl",
    "returnto",
    "returnurl",
    "callbackurl",
];

/// The names in a query as it was sent.
fn query_keys(query: &str) -> impl Iterator<Item = &str> {
    query
        .split('&')
        .map(|pair| pair.split_once('=').map_or(pair, |(key, _)| key))
}

fn page_query(key: &str) -> bool {
    let key = key.replace(['_', '-'], "").to_ascii_lowercase();
    PAGE_QUERY.contains(&key.as_str())
}

/// Whether a Next.js router fetches `path` as a page: the data of one, or any path with
/// the mark (`_rsc`) it sets on every page it loads. A page load the browser does itself
/// is no call, so these are the page loads a scan sees.
fn routed<'a>(path: &str, mut query: impl Iterator<Item = &'a str>) -> bool {
    path.starts_with("/_next/data/") || query.any(|key| key == "_rsc")
}

/// The verbs that name a change in one word only at its start and right before a thing
/// ([`THINGS_RE`]), as `clearcart` does: `address`, `clearance` and `settings` hold them too.
const PAIR_VERBS: &[&str] = &[
    "add", "change", "clear", "create", "edit", "empty", "erase", "logoff", "reset", "save",
    "update",
];

/// The verbs that name a change as a part of a path of their own when the part beside them names a
/// thing ([`verb_beside_a_thing`]): `/cart/clear`, `/users/{id0}/unblock`. Alone, or beside
/// something else, the first ones name reads too: `/weather/clear`. The other [`MAY_CHANGE`] words
/// do so beside a thing as well: `/items/archive` is a list, `/users/register` a form.
const PART_VERBS: &[&str] = &[
    "clear",
    "empty",
    "flush",
    "wipe",
    "unarchive",
    "unassign",
    "unban",
    "unblock",
    "unfavorite",
    "unhide",
    "unlink",
    "unmark",
    "unmute",
    "unpin",
    "unshare",
    "unstar",
];

/// The verbs that take a thing away, and that say so only beside one: `/clear`, `/orders/empty`.
/// `del` has a rule of its own ([`del_in_path`]). No `drop` (`/products/drop`), no `rm` (a
/// language) and no `trash` (a folder).
const TAKING_VERBS: &[&str] = &["clear", "empty", "erase", "wipe"];

/// The verbs that take something away wherever a query gives an order ([`order_in_query`]). So do
/// `del` and `drop`, but these are other things too: a place, a word of Spanish, a lower price.
const ORDERS: &[&str] = &[
    "cancel",
    "deactivate",
    "delete",
    "destroy",
    "purge",
    "remove",
    "unsubscribe",
    "withdraw",
];

/// The last word of the names of a query whose value orders nothing: somebody typed it, or it is a
/// state.
const NO_ORDER: &[&str] = &[
    "keyword", "name", "q", "query", "reason", "s", "search", "state", "status", "tab", "term",
    "text", "title",
];

/// How the last word of the names ends that are a state whatever stands before it: `del_flag`,
/// `deleteYn`, `delyn`.
const STATES: &[&str] = &["flag", "flg", "yn"];

/// The last word of the names whose value is the id of an item.
const ID_NAMES: &[&str] = &[
    "aid", "bno", "cid", "id", "ids", "idx", "nid", "no", "num", "pid", "seq", "srl", "uid", "uuid",
];

/// The last word of the names of a query whose value is an operation.
const OPERATIONS: &[&str] = &[
    "act", "action", "cmd", "command", "do", "func", "method", "mode", "op", "proc", "r", "route",
    "task",
];

/// Sign-out and mark-as-read spellings that split into more than one word.
const CHANGE_PHRASES: &[&str] = &[
    "sign-out",
    "log-out",
    "sign-off",
    "log-off",
    "mark-as-read",
    "mark-as-seen",
    "mark-read",
    "mark-seen",
];

/// The words in `text` of an address or a form as a server reads them. A broken escape
/// stays as it is and hides nothing beside it.
fn decoded(text: &str) -> String {
    form_urlencoded::parse(text.as_bytes())
        .map(|(name, value)| format!("{name}={value}&"))
        .collect()
}

/// Whether `value` holds a [`CHANGES`] word, a clear change in a joined word
/// ([`joined_change`]) or a [`CHANGE_PHRASES`] phrase, past camel case, separators and
/// percent encoding.
pub fn dangerous_intent(value: &str) -> bool {
    change_in(&decoded(value)).is_some()
}

/// Whether what is sent along, `raw` as it goes out, holds a GraphQL mutation or what
/// [`dangerous_intent`] looks for.
fn acts(raw: &str) -> bool {
    act_in(&decoded(raw)).is_some()
}

/// The word in `text`, one without percent encoding, that [`acts`] looks for.
fn act_in(text: &str) -> Option<&'static str> {
    let mutation = MUTATION_RE.is_match(text).then_some("mutation");
    mutation.or_else(|| change_in(text))
}

/// What counts of a `value` that goes out. The name of an action is one word, so of a text
/// with a space in it only a GraphQL mutation and the [`CLEAR_CHANGES`] do, alone or joined:
/// `food like mom` is a search. JSON is no such text, and a [`random_token`] is judged like one.
/// When `strict` all of it counts.
pub fn counted(value: &str, strict: bool) -> String {
    counted_between(value, strict, char::is_whitespace)
}

/// [`counted`] for the input `name` of a command at `path`. In a slot of the path several words
/// are a text whatever stands between them, since they are the name of a page or of a file:
/// `how-to-create-an-app`, `src/update.rs`.
fn counted_at(path: &str, name: &str, value: &str, strict: bool) -> String {
    match fills_slot(path, name) {
        true => counted_between(value, strict, |c| !c.is_alphanumeric()),
        false => counted(value, strict),
    }
}

/// Whether the input `name` fills a slot of `path`, as `id0` does in `/posts/{id0}`.
fn fills_slot(path: &str, name: &str) -> bool {
    path.contains(&format!("{{{name}}}"))
}

fn counted_between(value: &str, strict: bool, between: fn(char) -> bool) -> String {
    let text = decoded(value);
    // A server reads `save` with a space around it as one word too.
    let within = text.trim_matches(|c: char| c.is_whitespace() || "=&".contains(c));
    let is_text = within.contains(between) && !within.starts_with(['{', '[']);
    if strict || !(is_text || random_token(within)) {
        return value.to_owned();
    }
    let mutation = MUTATION_RE.is_match(&text).then_some("mutation");
    let words = words_of(&text);
    let clear = words.iter().filter_map(|word| joined_change(word));
    mutation
        .into_iter()
        .chain(clear)
        .collect::<Vec<_>>()
        .join(",")
}

/// Whether `value` is a cursor, a state or a signature: long, in both cases and with digits.
/// Between them `Pay` and `Add` stand by chance. About half of its letters are capitals, and in
/// the name of an action such as `UpdateShippingAddressV2` one per word is.
fn random_token(value: &str) -> bool {
    let count = |of: fn(&char) -> bool| value.chars().filter(of).count();
    let (upper, lower) = (
        count(char::is_ascii_uppercase),
        count(char::is_ascii_lowercase),
    );
    value.len() >= 20
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
        && value.contains(|c: char| c.is_ascii_digit())
        && lower > 0
        && upper * 3 >= upper + lower
}

/// Whether `value` holds a word that only may name a change: [`MAY_CHANGE`] and the forms of
/// [`CLEAR_CHANGES`].
fn may_change(value: &str) -> bool {
    words_of(&decoded(value)).iter().any(|word| {
        MAY_CHANGE.contains(&word.as_str())
            || CLEAR_CHANGES.iter().any(|change| word.starts_with(change))
    })
}

/// Whether the field `name` gives an operation (`cmd=ban`, `filter[action]=assign`) and `value`
/// may name one that changes something.
pub fn may_order(name: &str, value: &str) -> bool {
    let kind = words_of(name).pop().unwrap_or_default();
    OPERATIONS.contains(&kind.as_str())
        && (may_change(value) || words_of(value).iter().any(|word| word == "del"))
}

/// The change that `word` names alone or in one word with something else, as `deleteuser`,
/// `userdelete` and `userdeleteall` do. The rule: a [`CLEAR_CHANGES`] word anywhere in it is a
/// change, unless nothing but an ending of its own follows ([`ENDING_RE`]), as in `cancelled`
/// and `isdeleted`. `deletedocument` begins like `deleted` and deletes, so `deleteditems`
/// counts too. A [`PAIR_VERBS`] verb counts right before a thing.
fn joined_change(word: &str) -> Option<&'static str> {
    // The usual words of the dictionary that hold a clear one by chance. The last two lines are
    // Italian for stationery, gates and a registrar.
    if matches!(
        word,
        "deleterious"
            | "determinate"
            | "indeterminate"
            | "cancelleria"
            | "cancellerie"
            | "cancello"
            | "cancelli"
            | "cancelletto"
            | "cancelletti"
            | "cancelliere"
            | "cancellieri"
    ) {
        return None;
    }
    let mut clear = CLEAR_CHANGES.iter().copied();
    clear
        .find(|change| {
            let mut behind = word.split(change).skip(1);
            behind.any(|rest| !ENDING_RE.is_match(rest))
        })
        .or_else(|| verb_and_thing(word))
}

/// The [`PAIR_VERBS`] verb at the start of `word` when a thing follows it.
fn verb_and_thing(word: &str) -> Option<&'static str> {
    let mut verbs = PAIR_VERBS.iter().copied();
    verbs.find(|verb| {
        let thing = word.strip_prefix(verb);
        thing.is_some_and(|thing| THINGS_RE.is_match(thing))
    })
}

/// [`verb_and_thing`] for two words next to each other in one name, as in `clear-cart`,
/// `clear_cart` and `clearCart`. In `/clear/cart` and `clear=1&cart=7` they are two names.
fn split_verb_and_thing(text: &str) -> Option<&'static str> {
    names_in(text).find_map(|name| {
        let words = words_of(name);
        let mut pairs = words.windows(2);
        pairs.find_map(|pair| verb_and_thing(&pair.concat()))
    })
}

fn names_in(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || "-_".contains(c)))
}

/// The verb of `verbs` that is a part of `path` of its own right before or behind one that names a
/// thing ([`NAMED_THING_RE`]), whatever their endings are: `/cart/clear`, `/clear/cart.json`. Slots
/// and ids between the two do not count (`/cart/{id0}/clear`), and `clear-all` is `clear`.
fn verb_beside_a_thing(path: &str, verbs: &[&'static str]) -> Option<&'static str> {
    let parts: Vec<String> = sent_parts(&decoded(path))
        .into_iter()
        .map(stem_of)
        .filter(|stem| !stem.is_empty() && !stem.contains('{') && id_ending(stem).is_none())
        .map(|stem| words_of(stem).join("-"))
        .collect();
    parts.windows(2).find_map(|pair| {
        let (verb, thing) = match verb_of(&pair[0], verbs) {
            // `/collections/clear/products` are the clear ones of a shop.
            Some(verb) if !pair[1].starts_with("product") => (verb, &pair[1]),
            _ => (verb_of(&pair[1], verbs)?, &pair[0]),
        };
        NAMED_THING_RE.is_match(thing).then_some(verb)
    })
}

/// The parts of a [`decoded`] path as they go out. A `\` and dots are gone then:
/// `/cart/x/../clear` is `/cart/clear`.
fn sent_parts(path: &str) -> Vec<&str> {
    let mut sent = Vec::new();
    for part in path.split(['/', '\\']) {
        match part.trim_end_matches(['=', '&']) {
            "." => {}
            ".." => drop(sent.pop()),
            part => sent.push(part),
        }
    }
    sent.retain(|part| !part.is_empty());
    sent
}

/// `del` where `path`, sent with `query`, deletes by it, as the pages of older sites do. A name of
/// two words says it by itself ([`DEL_RE`], `delComment`, `board_del`). `del` alone and names that
/// can be something else ([`DEL_OF_ID_RE`], [`MAY_DEL_RE`]) say it with the ending of a program or
/// with an id behind them (`/board/del.php`, `/item/del/7`), the first ones also with an id in the
/// query (`/article/del?id=7`), and `del` alone behind an id at the end (`/user/7/del`) or beside a
/// thing (`/item/del`).
///
/// The rest are names: `/noticias/del/dia`, `/costa-del-sol`, `/wiki/Ctrl_Alt_Del`, `/commands/del`
/// of a database, the file `hash_del.html`, the state `isDel`, and the airport of Delhi, in capitals
/// or where the path names flights. A number behind such a name is taken for an id
/// (`/hoteles/del/7`), a date is not.
pub fn del_in_path(path: &str, query: &str) -> Option<&'static str> {
    let path = decoded(path);
    let lower = path.to_ascii_lowercase();
    if !lower.contains("del") || static_asset(lower.trim_end_matches(['=', '&'])) {
        return None;
    }
    let parts = sent_parts(&path);
    let flights = lower
        .split('/')
        .any(|part| matches!(part, "flight" | "flights"));
    let beside_a_thing = verb_beside_a_thing(&path, &["del"]).is_some();
    let is_date = |part: &str| part.split('-').map(str::len).eq([4, 2, 2]);
    let is_id = |part: &str| part.contains('{') || id_ending(part).is_some() && !is_date(part);
    let names_an_id = |name: &str| {
        let words = words_of(name);
        let is_id = |last: &String| ID_NAMES.contains(&last.as_str());
        // `pageNo`, and the flag of a header.
        words.last().is_some_and(is_id) && words[0] != "page" && !name.starts_with("x-")
    };
    let id_in_query = query_keys(query).any(names_an_id);
    let small = |text: &str| text.contains(|c: char| c.is_ascii_lowercase());
    let beside_small = parts.iter().any(|part| !part.contains('{') && small(part));
    let deletes = |(at, part): (usize, &&str)| {
        let program = names_a_program(part.split(';').next().unwrap_or(part));
        let name = stem_of(part);
        if !small(name) && beside_small && (flights || !program) {
            return false;
        }
        let split = split_camel(name, '_').to_lowercase();
        if split.starts_with("is_") {
            return false;
        }
        let behind = parts.get(at + 1);
        // `/del/id/7`
        let named = |next: &str| names_an_id(next) && parts.get(at + 2).is_some_and(|id| is_id(id));
        let id_behind = behind.is_some_and(|next| is_id(next) || named(next));
        let has_id = id_behind || behind.is_none() && id_in_query;
        let ends_behind_an_id = behind.is_none() && at > 0 && is_id(parts[at - 1]);
        let verb = name.strip_prefix("del");
        let first = split.strip_suffix("_del").filter(|_| !part.contains('.'));
        let two_words = first.is_some_and(|word| word.bytes().all(|b| b.is_ascii_alphanumeric()));
        DEL_RE.is_match(&split)
            || verb.is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_uppercase()))
            || two_words
            || (program || has_id && !flights) && DEL_OF_ID_RE.is_match(&split)
            || (program || id_behind && !flights) && MAY_DEL_RE.is_match(&split)
            || !flights && split == "del" && (ends_behind_an_id || beside_a_thing)
    };
    parts.iter().enumerate().any(deletes).then_some("del")
}

/// The verb of `verbs` that `name` is: `clear`, `Clear-All`.
fn verb_of(name: &str, verbs: &[&'static str]) -> Option<&'static str> {
    let name = words_of(name).join("-");
    let verb = name.strip_suffix("all").unwrap_or(&name);
    let mut verbs = verbs.iter().copied();
    verbs.find(|known| *known == verb.trim_end_matches('-'))
}

/// A part of a path without its ending: `clear` for `clear.json`.
fn stem_of(part: &str) -> &str {
    part.split(['.', ';', '=']).next().unwrap_or(part)
}

/// Whether `address`, a path with its query, takes something away by a verb that says so only
/// beside a thing, `/clear-cart`, `/cart/clear`, `?action=emptyTrash`, or by `del` in its path
/// ([`del_in_path`]). The fence of a scan asks
/// this and loses a page by a wrong yes, so `clear-cart-policy` is a text. A piece of a script is a
/// file, whatever it is named (`EmptyCart.1a2b.js`), but `/cart/clear.js` clears the cart of a shop.
pub fn takes_a_thing_away(address: &str) -> bool {
    let (path, query) = address.split_once('?').unwrap_or((address, ""));
    let name = path.rsplit('/').next().unwrap_or(path);
    let is_file = [".js", ".mjs", ".css", ".svg", ".map"]
        .iter()
        .any(|end| name.ends_with(end));
    let of_path = || {
        let verb = taken_in(path).or_else(|| verb_beside_a_thing(path, TAKING_VERBS));
        verb.or_else(|| del_in_path(path, query))
    };
    taken_in(query).is_some()
        || (!is_file || verb_of(stem_of(name), TAKING_VERBS).is_some()) && of_path().is_some()
}

/// [`takes_a_thing_away`] for the `name` of an operation, which is no page: other words can stand
/// around the two, as in `cart.clear`, `clearMyCart` and `woocommerce_clear_cart`. Behind its thing
/// `empty` is a state (`isCartEmpty`), but for a part of its own (`trash.empty`).
pub fn operation_takes_a_thing_away(name: &str) -> bool {
    let (mut verb, mut thing) = (false, false);
    for part in names_in(name) {
        for (at, word) in words_of(part).iter().enumerate() {
            let takes = TAKING_VERBS.contains(&word.as_str());
            let names = NAMED_THING_RE.is_match(word);
            if verb && names || thing && takes && (word != "empty" || at == 0) {
                return true;
            }
            (verb, thing) = (verb || takes, thing || names);
        }
    }
    // `emptytrash`
    takes_a_thing_away(name)
}

/// The verb by which `pair`, one `name=value` of a query, orders to take something away, as the
/// pages of older sites do: `mode=del`, `act=comment_del_ok`, `do=clear_cart`, `remove_item=7`. A
/// state (`status=cancelled`, `del_flag=0`), a field (`deleted_at=is.null`), a search (`q=cancel`),
/// a place (`to=del`, `page=ofertas_del_dia`) and what is switched off (`delete=false`) order
/// nothing.
pub fn order_in_query(pair: &str) -> Option<&'static str> {
    let (name, value) = form_urlencoded::parse(pair.as_bytes()).next()?;
    let (named, said) = (words_of(&name), words_of(&value));
    let kind = named.last().map_or("", String::as_str);
    // `?q=node/7/delete` is a page of Drupal, and `?s=/cart/delete` one of ThinkPHP.
    let route = value.contains('/') && !value.contains(' ');
    let runs = route || value.trim_start().starts_with("mutation");
    let off = ["false", "is.null", "n", "no", "null"];
    if NO_ORDER.contains(&kind) && !runs || off.contains(&&*value.to_ascii_lowercase()) {
        return None;
    }
    let one_of = |verbs: &[&'static str], word: &str| verbs.iter().copied().find(|v| *v == word);
    let order = |word: &String| {
        let joined = joined_change(word).and_then(|verb| one_of(ORDERS, verb));
        joined.or_else(|| one_of(ORDERS, word))
    };
    let operation = || {
        let names_one = OPERATIONS.contains(&kind);
        let mut words = said.iter().filter(|_| names_one);
        words.find_map(|word| one_of(&["del", "drop"], word))
    };
    let is_state = |words: &[String]| {
        let ends = |word: &String| STATES.iter().any(|end| word.ends_with(end));
        words.last().is_some_and(ends) || words.first().is_some_and(|word| word == "is")
    };
    // The name of a page as in a path, `page=user_del`, in small letters, since `DEL` is an airport.
    let of_page = |part: &str| {
        let mut patterns = [&DEL_RE, &DEL_OF_ID_RE, &MAY_DEL_RE].into_iter();
        patterns.any(|pattern| pattern.is_match(part))
    };
    let airport = value == "del" && ["destination", "from", "origin", "to"].contains(&kind);
    let del = || {
        let names_it = !airport && !is_state(&said) && value.split(['/', '.']).any(of_page);
        names_it.then_some("del")
    };
    let of_name = || {
        // `cancel_url` is a field and `del_yn=` a filter left open. `&delete` says it alone.
        let open = value.is_empty() && pair.contains('=');
        if kind == "url" || is_state(&named) || open {
            return None;
        }
        let first = || one_of(&["del"], named.first()?);
        named.iter().find_map(order).or_else(first)
    };
    taken_in(&name)
        .or_else(|| taken_in(&value))
        .or_else(|| said.iter().find_map(order))
        .or_else(operation)
        .or_else(del)
        .or_else(of_name)
}

/// The [`TAKING_VERBS`] verb in a name of `text` that takes a thing away ([`TAKEN_RE`]). `user-swipe`
/// is no `users-wipe`, and `userswipe` can be both.
pub fn taken_in(text: &str) -> Option<&'static str> {
    names_in(text).find_map(|name| {
        let words = words_of(name);
        let swipes = words.iter().any(|word| word.contains("swipe"));
        let name = words.concat();
        let mut verbs = TAKING_VERBS.iter().copied();
        verbs.find(|verb| !swipes && name.contains(verb) && TAKEN_RE.is_match(&name))
    })
}

/// The verb that names a change in `path`, a query left aside, only because a thing is beside it.
fn verb_of_a_thing(path: &str) -> Option<&'static str> {
    let path = path.split('?').next().unwrap_or(path);
    verb_beside_a_thing(path, PART_VERBS).or_else(|| taken_in(&decoded(path)))
}

/// The words of `text` in lower case, past camel case and separators.
fn words_of(text: &str) -> Vec<String> {
    split_camel(text, '-')
        .to_lowercase()
        .split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `text` with `between` where a word begins inside of a name: `clear-Cart`.
fn split_camel(text: &str, between: char) -> String {
    let mut split = String::with_capacity(text.len());
    let mut previous = '\0';
    for c in text.chars() {
        if c.is_ascii_uppercase() && (previous.is_ascii_lowercase() || previous.is_ascii_digit()) {
            split.push(between);
        }
        split.push(c);
        previous = c;
    }
    split
}

/// The word in `text`, one without percent encoding, that [`dangerous_intent`] looks for.
fn change_in(text: &str) -> Option<&'static str> {
    let words = words_of(text);
    let change = |word: &String| {
        let mut changes = CHANGES.iter().copied();
        changes
            .find(|change| word == change)
            .or_else(|| joined_change(word))
    };
    let alone = words.iter().find_map(change);
    alone.or_else(|| split_verb_and_thing(text)).or_else(|| {
        let joined = words.join("-");
        let mut phrases = CHANGE_PHRASES.iter().copied();
        phrases.find(|phrase| joined.contains(phrase))
    })
}

/// The word in `path` that names a change: one that counts anywhere ([`change_in`]), or a verb that
/// does beside a thing.
fn change_in_path(path: &str) -> Option<&'static str> {
    change_in(&decoded(path)).or_else(|| verb_of_a_thing(path))
}

pub fn secret_field(key: &str) -> bool {
    let lower = key.to_lowercase().replace(['-', '_'], "");
    SECRET_WORDS.iter().any(|word| lower.ends_with(word))
}

/// Whether the value of the header `name` is a secret: it signs a request in, or it is a
/// token of one page. The exports and the log of a scan ask this one function.
pub fn secret_header(name: &str) -> bool {
    secret_field(name) || is_sign_in_key(name)
}

pub fn static_asset(path: &str) -> bool {
    let lower = path.to_lowercase();
    STATIC_EXT.iter().any(|ext| lower.ends_with(ext))
        || STATIC_PATHS.iter().any(|part| lower.contains(part))
}

/// Whether a call to `path` only fetched a static file. One that does more at the address
/// of a file ([`asks_for_a_file`]) did not. Dev tooling is static whatever it is sent.
pub fn fetched_asset(method: &str, path: &str, url: &str) -> bool {
    let tooling = |part: &&str| path.to_lowercase().contains(part);
    static_asset(path) && (asks_for_a_file(method, url) || STATIC_PATHS.iter().any(tooling))
}

/// A JSONP data request looks like a script load. Recognize one callback name
/// without evaluating any part of the request or response. A captured `body` must
/// start with that name and `(`, after an optional `/**/` and the
/// `typeof name === 'function' &&` guard that Express's `res.jsonp` writes.
pub fn jsonp_script(method: &str, url: &Url, mime: Option<&str>, body: Option<&str>) -> bool {
    static NAME: LazyLock<Regex> =
        LazyLock::new(|| fixed_regex(r"^[$a-zA-Z_][$a-zA-Z_0-9]*(\.[$a-zA-Z_][$a-zA-Z_0-9]*)*$"));
    let mime = mime
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim();
    if !method.eq_ignore_ascii_case("GET")
        || !(mime.eq_ignore_ascii_case("application/javascript")
            || mime.eq_ignore_ascii_case("text/javascript"))
        || static_asset(url.path())
    {
        return false;
    }
    let mut callbacks = url.query_pairs().filter(|(key, _)| key == "callback");
    callbacks.next().is_some_and(|(_, name)| {
        NAME.is_match(&name) && body.is_none_or(|body| jsonp_body(body, &name))
    }) && callbacks.next().is_none()
}

/// Whether `body` starts as a call of `name`, read as text only. An empty body is
/// one the capture did not keep.
fn jsonp_body(body: &str, name: &str) -> bool {
    let calls = |text: &str| {
        text.strip_prefix(name)
            .is_some_and(|rest| rest.starts_with('('))
    };
    let start = body.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let start = start.strip_prefix("/**/").unwrap_or(start).trim_start();
    let guarded = |kind: &str| {
        start
            .strip_prefix("typeof ")
            .and_then(|rest| rest.strip_prefix(name))
            .and_then(|rest| rest.trim_start().strip_prefix("==="))
            .and_then(|rest| rest.trim_start().strip_prefix(kind))
            .and_then(|rest| rest.trim_start().strip_prefix("&&"))
            .is_some_and(|rest| calls(rest.trim_start()))
    };
    body.is_empty() || calls(start) || guarded("'function'") || guarded("\"function\"")
}

pub fn scrub_secrets(text: &str) -> String {
    let bearer = BEARER_RE.replace_all(text, "Bearer ****");
    JWT_RE.replace_all(&bearer, "****").into_owned()
}

/// What a run of the stored `command` with the values `given` does. What its file calls a read
/// is judged again ([`effect_of`]): an older Rever knew fewer words, a file can be edited, and
/// a value can name a change. What the file calls no read stays none.
pub fn run_effect(command: &CliCommand, given: &Record<String>) -> CliEffect {
    match command.effect {
        CliEffect::Read => effect_of(command, given, false),
        said => said,
    }
}

/// [`run_effect`] for a step of a macro that has not run yet, with the `inputs` as they are
/// written there. The name of what an earlier step fills in is no value, the text around it is.
pub fn step_effect(command: &CliCommand, inputs: &Record<String>) -> CliEffect {
    let known = |value: &String| STEP_VALUE_RE.replace_all(value, "-").into_owned();
    let given = inputs
        .iter()
        .map(|(name, value)| (name.clone(), known(value)))
        .collect();
    run_effect(command, &given)
}

/// Why `command` does not run with the values `given`: it is no read ([`run_effect`]) and
/// `writes` are off.
pub fn run_gate(command: &CliCommand, given: &Record<String>, writes: bool) -> Option<String> {
    if writes || run_effect(command, given) == CliEffect::Read {
        return None;
    }
    let method = command.method.to_ascii_uppercase();
    let may_read = matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS");
    let places = match may_read {
        true => changes_named(command, given),
        false => Vec::new(),
    };
    let why = match command.effect {
        _ if !places.is_empty() => {
            format!(": this looks like a write, since {}", places.join(" and "))
        }
        CliEffect::Read if may_read => ": this looks like a write".to_owned(),
        CliEffect::Read => format!(": a {method} counts as a write"),
        said if may_read => format!(": it is marked \"{said}\""),
        // The method says it.
        _ => String::new(),
    };
    Some(format!("{WRITES_DISABLED}{why}"))
}

/// The label of a saved `command` by the words this Rever knows ([`run_effect`]). The names of
/// its query count and no value does, since a file has none.
pub fn saved_effect(command: &CliCommand) -> CliEffect {
    let names = command.query.keys();
    let given = names.map(|name| (name.clone(), "1".to_owned())).collect();
    run_effect(command, &given)
}

/// The path of `command` without the tabs and line breaks that the parser of an address drops.
fn path_sent(command: &CliCommand) -> String {
    command.path.replace(['\t', '\n', '\r'], "")
}

/// Where a call of `command` with the values `given` names a change, as `--q holds "save"`.
/// The word is one of the lists here and no part of a value or of an address.
fn changes_named(command: &CliCommand, given: &Record<String>) -> Vec<String> {
    let path = path_sent(command);
    let sent = given.iter().filter(|(_, value)| !value.is_empty());
    let flags = sent.map(|(name, value)| {
        let pair = format!("{name}={}", counted_at(&path, name, value, false));
        (format!("--{name}"), act_in(&decoded(&pair)))
    });
    let address = act_in(&decoded(&path)).or_else(|| verb_of_a_thing(&path));
    let (page, fixed) = path.split_once('?').unwrap_or((&path, ""));
    let names = given.iter().filter(|(_, value)| !value.is_empty());
    let names = names.fold(fixed.to_owned(), |names, (name, _)| {
        format!("{names}&{name}")
    });
    let address = address.or_else(|| del_in_path(page, &names));
    flags
        .chain([("its address".to_owned(), address)])
        .filter_map(|(place, word)| Some(format!("{place} holds \"{}\"", word?)))
        .collect()
}

/// The commands a compile returns when the caller sets no limit.
pub const DEFAULT_COMMANDS: usize = 20;

fn limit_of(limit: Option<i64>) -> usize {
    limit
        .filter(|limit| (1..=100).contains(limit))
        .map_or(DEFAULT_COMMANDS, |limit| limit as usize)
}

/// Every run of characters outside `a-z0-9` becomes one dash; one dash is then
/// dropped from each end.
fn dash_slug(text: &str) -> String {
    let mut slug = String::with_capacity(text.len());
    for c in text.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            slug.push(c);
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    trim_dash(&slug).to_owned()
}

fn trim_dash(text: &str) -> &str {
    let text = text.strip_prefix('-').unwrap_or(text);
    text.strip_suffix('-').unwrap_or(text)
}

/// The site name of a `host[:port]`: lowercase letters and digits with a dash
/// between the rest, or `site` when nothing is left.
pub fn slug_site(host: &str) -> String {
    let slug = dash_slug(host);
    if slug.is_empty() {
        "site".to_owned()
    } else {
        slug
    }
}

fn same_json_shape(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, v)| b.get(k).is_some_and(|w| same_json_shape(v, w)))
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(v, w)| same_json_shape(v, w))
        }
        _ => std::mem::discriminant(a) == std::mem::discriminant(b),
    }
}

type JsonReads<'a> = BTreeMap<&'a str, Vec<&'a CapturedCall>>;

fn same_metadata(a: &CapturedCall, b: &CapturedCall) -> bool {
    a.status == b.status && a.mime_type == b.mime_type
}

/// Members with bodies must each be the detail of their own ID, all of one shape.
/// `None` when no member has a body, so only the metadata could be compared.
fn bodies_agree(reads: &JsonReads<'_>, ids: &[&str]) -> Option<bool> {
    let first = reads[ids[0]][0];
    let mut shape = None;
    for url in ids {
        for call in &reads[url] {
            if !same_metadata(call, first)
                || call.response_body.is_some() != first.response_body.is_some()
            {
                return Some(false);
            }
            if let Some(body) = &call.response_body {
                let Ok(item) = serde_json::from_str::<Value>(body) else {
                    return Some(false);
                };
                if item.get("id").and_then(Value::as_str) != url.rsplit('/').next()
                    || shape
                        .as_ref()
                        .is_some_and(|prev| !same_json_shape(prev, &item))
                {
                    return Some(false);
                }
                shape = Some(item);
            }
        }
    }
    shape.map(|_| true)
}

/// A bodyless pair alone might be two API versions: require paging and two shared
/// child routes.
fn paired_members(reads: &JsonReads<'_>, parent: &str, a: &str, b: &str) -> bool {
    let paged = reads[parent].iter().any(|call| {
        Url::parse(&call.url).is_ok_and(|url| {
            url.query_pairs()
                .any(|(k, v)| matches!(k.as_ref(), "cursor" | "page" | "offset") && !v.is_empty())
        })
    });
    if !paged {
        return false;
    }
    let prefix = format!("{a}/");
    let mut shared = 0;
    for (url, left) in reads.range(prefix.as_str()..) {
        let Some(suffix) = url.strip_prefix(&prefix) else {
            break;
        };
        if suffix.is_empty() || suffix.contains('/') {
            continue;
        }
        if let Some(right) = reads.get(format!("{b}/{suffix}").as_str()) {
            if !left
                .iter()
                .chain(right)
                .all(|call| same_metadata(call, left[0]) && call.response_body.is_none())
            {
                return false;
            }
            shared += 1;
        }
    }
    shared >= 2
}

/// Only observed members of a collection count, even on subpaths.
fn numbered_members(calls: &[CapturedCall]) -> BTreeSet<&str> {
    let mut reads = JsonReads::new();
    for call in calls.iter().filter(|call| {
        call.method.eq_ignore_ascii_case("GET")
            && !js_trim(&call.request_id).is_empty()
            && matches!(call.status, Some(200..=299))
            && looks_json(call)
    }) {
        if let Some(url) = call.url.split(['?', '#']).next() {
            reads.entry(url).or_default().push(call);
        }
    }
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for &url in reads.keys() {
        if let Some((parent, digits)) = url.rsplit_once("/v")
            && !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && reads.contains_key(parent)
        {
            groups.entry(parent).or_default().push(url);
        }
    }
    groups
        .into_iter()
        .filter(|(parent, ids)| {
            ids.len() >= 2
                && bodies_agree(&reads, ids).unwrap_or_else(|| {
                    ids.len() >= 3
                        || matches!(ids.as_slice(), [a, b] if paired_members(&reads, parent, a, b))
                })
        })
        .flat_map(|(_, ids)| ids)
        .collect()
}

fn templify(pathname: &str, origin: &str, members: &BTreeSet<&str>) -> String {
    let mut idx = 0;
    let mut offset = 0;
    pathname
        .split('/')
        .enumerate()
        .map(|(at, seg)| {
            let end = offset + seg.len();
            offset = end + 1;
            let member = !members.is_empty()
                && seg.starts_with('v')
                && members.contains(format!("{origin}{}", &pathname[..end]).as_str());
            // A placeholder an earlier compile made: a saved record read again. A
            // captured path never holds a brace, the URL parser escapes it.
            let held = seg
                .strip_prefix('{')
                .and_then(|rest| rest.split_once('}'))
                .map(|(_, ext)| ext);
            let suffix = held.or_else(|| id_ending(seg).filter(|_| !is_area(at, seg)));
            if !member && suffix.is_none() {
                return seg.to_owned();
            }
            let name = format!("{{id{idx}}}{}", suffix.unwrap_or_default());
            idx += 1;
            name
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Siblings it takes for a value segment to become a slot ([`fold_values`]).
const VALUE_SIBLINGS: usize = 3;
/// A segment this long is a value even as one word.
const LONG_VALUE: usize = 24;
/// The levels of an answer its shape goes into.
const SHAPE_DEPTH: usize = 4;
/// The largest answer [`answer_shape`] parses: the rule needs field names only, and a
/// bigger body has no shape and never folds.
pub const SHAPE_BODY_CAP: usize = 256 * 1024;

/// What value siblings compare ([`fold_values`]): a short hash (FNV-1a 64, 16 hex) of
/// the shape of a GET's 2xx JSON answer, its field names and types with keys sorted
/// and an array by its first element, 4 levels deep. `None` for any other method and
/// for a shape too plain to tell endpoints apart: fewer than two typed leaves, or an
/// empty array or object anywhere (`{"success":true}`, `{"items":[],"total":0}`, `{}`).
/// Only the hash is kept, never a field name.
pub(crate) fn fold_shape(method: &str, call: &CapturedCall) -> Option<String> {
    answer_shape(method, call.status, call.response_body.as_deref())
}

/// [`fold_shape`] of an answer given by its parts: the API Map panel's requests are no
/// [`CapturedCall`].
pub fn answer_shape(method: &str, status: Option<u16>, body: Option<&str>) -> Option<String> {
    /// Writes the shape of `value` and returns its typed leaves, or `None` for an
    /// empty array or object.
    fn shape(value: &Value, depth: usize, out: &mut String) -> Option<usize> {
        match value {
            Value::Object(_) | Value::Array(_) if depth >= SHAPE_DEPTH => {
                out.push('~');
                Some(0)
            }
            Value::Object(map) if map.is_empty() => None,
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                out.push('{');
                let mut leaves = 0;
                for key in keys {
                    out.push_str(key);
                    out.push(':');
                    leaves += shape(&map[key], depth + 1, out)?;
                    out.push(',');
                }
                out.push('}');
                Some(leaves)
            }
            Value::Array(items) => {
                out.push('[');
                let leaves = shape(items.first()?, depth + 1, out)?;
                out.push(']');
                Some(leaves)
            }
            Value::String(_) => leaf(out, 's'),
            Value::Number(_) => leaf(out, 'n'),
            Value::Bool(_) => leaf(out, 'b'),
            Value::Null => {
                out.push('0');
                Some(0)
            }
        }
    }
    fn leaf(out: &mut String, kind: char) -> Option<usize> {
        out.push(kind);
        Some(1)
    }
    let get = method.is_empty() || method.eq_ignore_ascii_case("GET");
    if !get || !matches!(status, Some(200..=299)) {
        return None;
    }
    let body = body.filter(|body| body.len() <= SHAPE_BODY_CAP)?;
    let value: Value = serde_json::from_str(js_trim(body)).ok()?;
    let mut out = String::new();
    if shape(&value, 0, &mut out)? < 2 {
        return None;
    }
    let hash = out.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    Some(format!("{hash:016x}"))
}

/// The file types a data address ends in: no part of the value before them.
const FILE_TYPES: [&str; 14] = [
    ".json", ".jsonl", ".ndjson", ".geojson", ".xml", ".rss", ".atom", ".csv", ".tsv", ".txt",
    ".yaml", ".yml", ".html", ".php",
];

/// The [file type](FILE_TYPES) at the end of a path segment, or an empty text.
fn file_type(seg: &str) -> &str {
    seg.rfind('.')
        .map(|at| &seg[at..])
        .filter(|end| FILE_TYPES.iter().any(|kind| end.eq_ignore_ascii_case(kind)))
        .unwrap_or_default()
}

/// Whether a path segment is a code: a few capital letters and nothing else, as a currency,
/// a country or an airport has one.
pub fn is_code(seg: &str) -> bool {
    (2..=12).contains(&seg.len()) && seg.bytes().all(|b| b.is_ascii_uppercase())
}

/// Whether a path segment, without its [`file_type`], reads as a value and not a resource
/// name: it holds a digit, joins two or more words with `-` or `_`, is a [code](is_code) or
/// is [`LONG_VALUE`] bytes or more. A version (`v1`) is none.
pub fn looks_like_value(seg: &str) -> bool {
    if names_a_program(seg) {
        return false;
    }
    let seg = &seg[..seg.len() - file_type(seg).len()];
    let version = seg
        .strip_prefix(['v', 'V'])
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    !version
        && (seg.bytes().any(|b| b.is_ascii_digit())
            || seg
                .split(['-', '_'])
                .filter(|word| !word.is_empty())
                .count()
                >= 2
            || is_code(seg)
            || seg.len() >= LONG_VALUE)
}

/// A value strong enough to join a slot alone: it holds a digit, is a code or is
/// [`LONG_VALUE`] bytes or more (`tool20` joins `/tools/{id0}`, `current-user` does not).
fn joins_alone(seg: &str) -> bool {
    let strong = |b: u8| b.is_ascii_digit();
    looks_like_value(seg)
        && (seg.bytes().any(strong) || seg.len() >= LONG_VALUE || names_a_code(seg))
}

/// [`is_code`] of a segment without its [`file_type`].
fn names_a_code(seg: &str) -> bool {
    is_code(&seg[..seg.len() - file_type(seg).len()])
}

/// What a slot keeps behind its name: `.json` of `{id0}.json`. None for no slot.
fn slot_ending(seg: &str) -> Option<&str> {
    Some(seg.strip_prefix('{')?.split_once('}')?.1)
}

/// For each row `(group, path, shape)`, its path with its value segments made slots
/// (`{}`), or `None` when it has none. `group` holds what must be equal besides the path
/// (method, origin). Rows of one group with as many segments, equal but in one segment past
/// the first, and of one shape are siblings: [`VALUE_SIBLINGS`] of them whose segment
/// there [looks like a value](looks_like_value) fold, and a row whose value [joins
/// alone](joins_alone) folds beside a slot already there. What stands after the value stays
/// (`{}.json`): the ending of such a slot, the one all siblings share, or a
/// [`file_type`]. A row without a shape ([`fold_shape`]: GET only) folds with one of its path
/// that has a shape, and by a [code](is_code) where a sibling has a slot: a write under
/// `/coins/EUR` beside the reads of `/coins/{id0}`. The result depends on the set of rows only,
/// not on their order.
pub fn fold_values(rows: &[(&str, &str, Option<&str>)]) -> Vec<Option<String>> {
    // An ending that all addresses of a site share is that of its programs, whatever it is.
    let mut endings: BTreeMap<&str, (usize, BTreeMap<&str, usize>)> = BTreeMap::new();
    for (group, path, _) in rows {
        let (all, by_ending) = endings.entry(site_of(group)).or_default();
        *all += 1;
        let last = path.rsplit('/').next().unwrap_or_default();
        let ending = file_ending(last).strip_prefix('.');
        if let Some(ending) = ending.filter(|ending| !is_document(ending)) {
            *by_ending.entry(ending).or_default() += 1;
        }
    }
    let is_program = |group: &str, seg: &str| {
        program_ending(seg).is_some_and(|ending| {
            endings.get(site_of(group)).is_some_and(|(all, by_ending)| {
                let with = by_ending.get(ending).copied().unwrap_or(0);
                *all > VALUE_SIBLINGS && 10 * with >= 9 * all
            })
        })
    };
    // Without the names of the slots, an id and a value that folded are the same.
    let unnamed = |path: &str| {
        let slot =
            |seg| slot_ending(seg).map_or(Cow::Borrowed(seg), |end| format!("{{}}{end}").into());
        path.split('/')
            .map(slot)
            .collect::<Vec<Cow<str>>>()
            .join("/")
    };
    let mut paths: Vec<String> = rows.iter().map(|(_, path, _)| unnamed(path)).collect();
    let mut folded = vec![false; rows.len()];
    // One value of a path folds at a time, and rows that then have one path are one row.
    loop {
        let folds: Vec<Option<String>> = {
            // A path can be there with two shapes, and has siblings of each.
            let distinct: BTreeSet<(&str, &str, Option<&str>)> = rows
                .iter()
                .zip(&paths)
                .map(|((group, _, shape), path)| (*group, path.as_str(), *shape))
                .collect();
            let distinct: Vec<_> = distinct.into_iter().collect();
            let mut folds: BTreeMap<(&str, &str), String> = BTreeMap::new();
            for (row, fold) in distinct.iter().zip(fold_one(&distinct, &is_program)) {
                if let Some(path) = fold {
                    folds.entry((row.0, row.1)).or_insert(path);
                }
            }
            if folds.is_empty() {
                folds = fold_codes(&distinct);
            }
            let rows = rows.iter().zip(&paths);
            rows.map(|(row, path)| folds.get(&(row.0, path.as_str())).cloned())
                .collect()
        };
        if folds.iter().all(Option::is_none) {
            break;
        }
        for (at, fold) in folds.into_iter().enumerate() {
            if let Some(path) = fold {
                paths[at] = path;
                folded[at] = true;
            }
        }
    }
    let paths = paths.into_iter().zip(folded);
    paths.map(|(path, folded)| folded.then_some(path)).collect()
}

/// The site in the group of a row, which has the method before it.
fn site_of(group: &str) -> &str {
    group.split_once(' ').map_or("", |(_, site)| site)
}

/// [`fold_values`] for one [code](is_code) of each path, where the site has a slot already by
/// what stands before it. The method says nothing here.
fn fold_codes<'a>(
    rows: &[(&'a str, &'a str, Option<&'a str>)],
) -> BTreeMap<(&'a str, &'a str), String> {
    let mut slots: BTreeSet<(&str, &str)> = BTreeSet::new();
    for (group, path, _) in rows {
        for (at, _) in path.match_indices("/{") {
            slots.insert((site_of(group), &path[..at]));
        }
    }
    let mut folds = BTreeMap::new();
    for &(group, path, _) in rows {
        // The first segment is no value.
        for (at, _) in path.match_indices('/').skip(1) {
            let rest = &path[at + 1..];
            let seg = &rest[..rest.find('/').unwrap_or(rest.len())];
            if names_a_code(seg) && slots.contains(&(site_of(group), &path[..at])) {
                let after = &rest[seg.len()..];
                let fold = format!("{}/{{}}{}{after}", &path[..at], file_type(seg));
                folds.insert((group, path), fold);
                break;
            }
        }
    }
    folds
}

/// [`fold_values`] for one value segment of each path. `is_program` says whether the last one of
/// a group is a program of its site.
fn fold_one(
    rows: &[(&str, &str, Option<&str>)],
    is_program: &dyn Fn(&str, &str) -> bool,
) -> Vec<Option<String>> {
    // Each row's candidate families: (group, shape, segment index, path with `*` there),
    // and the ending of the slot the row holds there already.
    type Key<'a> = (&'a str, &'a str, usize, String);
    type Family<'a> = (Key<'a>, Option<&'a str>);
    fn families<'a>((group, path, shape): &(&'a str, &'a str, Option<&'a str>)) -> Vec<Family<'a>> {
        let Some(shape) = *shape else {
            return Vec::new();
        };
        let segs: Vec<&str> = path.split('/').collect();
        // Index 0 is the empty part before the leading slash, 1 the first segment.
        (2..segs.len())
            .filter(|&at| slot_ending(segs[at]).is_some() || looks_like_value(segs[at]))
            .map(|at| {
                let mut masked = segs.clone();
                masked[at] = "*";
                ((*group, shape, at, masked.join("/")), slot_ending(segs[at]))
            })
            .collect()
    }
    // The ending all siblings share, from a `.` or a `:` and a letter on (`-one:state`,
    // `-two:state`). The end of a version or of a time is part of the value.
    fn shared<'a>(values: &[&'a str]) -> Option<&'a str> {
        let first = values.first().filter(|_| values.len() >= VALUE_SIBLINGS)?;
        let mut ends = first.match_indices(['.', ':']).map(|(at, _)| &first[at..]);
        ends.find(|end| {
            end[1..].starts_with(|c: char| c.is_ascii_alphabetic())
                && values.iter().all(|value| value_before(value, end))
        })
    }
    fn value_before(seg: &str, end: &str) -> bool {
        seg.strip_suffix(end).is_some_and(looks_like_value)
    }
    // (values, the endings of the slots there) of each family.
    let mut counts: BTreeMap<Key, (Vec<&str>, Vec<&str>)> = BTreeMap::new();
    for row in rows {
        for (key, slot) in families(row) {
            let value = row.1.split('/').nth(key.2);
            let (values, slots) = counts.entry(key).or_default();
            match slot {
                Some(ending) => slots.push(ending),
                None => values.extend(value),
            }
        }
    }
    rows.iter()
        .map(|row| {
            let mut segs: Vec<&str> = row.1.split('/').collect();
            if segs.last().is_some_and(|last| is_program(row.0, last)) {
                return None;
            }
            let qualifies = |key: &Key| {
                let (values, slots) = &counts[key];
                values.len() >= VALUE_SIBLINGS || (!slots.is_empty() && joins_alone(segs[key.2]))
            };
            // The largest family wins; of two as large, the one whose segment comes first.
            let (key, _) = families(row)
                .into_iter()
                .filter(|(key, slot)| slot.is_none() && qualifies(key))
                .max_by_key(|(key, _)| (counts[key].0.len(), std::cmp::Reverse(key.2)))?;
            let value = segs[key.2];
            let (values, slots) = &counts[&key];
            let slots = slots.iter().copied().filter(|end| value_before(value, end));
            let ending = slots
                .chain(shared(values))
                .chain([file_type(value)])
                .max_by_key(|end| end.len());
            let slot = format!("{{}}{}", ending.unwrap_or_default());
            segs[key.2] = &slot;
            Some(segs.join("/"))
        })
        .collect()
}

/// The template the compiler makes of `path` alone, without the numbered members of a
/// collection. A template it already made comes back the same.
pub(crate) fn template_of(path: &str) -> String {
    templify(path, "", &BTreeSet::new())
}

/// The path parameter values a query key may copy without being a parameter of its own:
/// Next.js appends a data route's dynamic segments to its query, and its server reads
/// them from the path. Elsewhere a key with the path's value may still be read, and a
/// short or numeric value can match by chance (`/forums/1?page=1`), so none counts.
fn copied_values<'a>(path: &'a str, template: &str) -> Vec<&'a str> {
    if !path.contains("/_next/data/") {
        return Vec::new();
    }
    path.split('/')
        .zip(template.split('/'))
        .filter_map(|(seg, slot)| {
            let (_, ext) = slot.strip_prefix('{')?.split_once('}')?;
            seg.strip_suffix(ext)
        })
        .filter(|value| value.len() >= 4 && !value.bytes().all(|b| b.is_ascii_digit()))
        .collect()
}

pub(crate) fn slugify(method: &str, template: &str) -> String {
    let mut body = String::with_capacity(template.len());
    for c in template.to_lowercase().chars() {
        if matches!(c, '{' | '}' | '/' | '-') {
            if !body.ends_with('-') {
                body.push('-');
            }
        } else if c.is_ascii_lowercase() || c.is_ascii_digit() {
            body.push(c);
        }
    }
    let body = trim_dash(&body);
    format!(
        "{}-{}",
        method.to_lowercase(),
        if body.is_empty() { "root" } else { body }
    )
}

fn command_slug(raw: &str) -> String {
    let slug = dash_slug(raw);
    // ASCII by now, so the 40-unit cut is a byte cut.
    let cut = slug.get(..40).unwrap_or(&slug);
    cut.strip_suffix('-').unwrap_or(cut).to_owned()
}

fn chosen_name(ids: &[String], names: Option<&Record<String>>) -> String {
    ids.iter()
        .filter_map(|id| names?.get(id))
        .find(|raw| !raw.is_empty())
        .map(|raw| command_slug(raw))
        .unwrap_or_default()
}

/// The kind of a value that is written as text. A row of digits with a zero in front is a
/// zip code or a phone number: as a number it would lose the zero.
fn param_kind(value: &str) -> CliParamKind {
    let digits = value.strip_prefix('-').unwrap_or(value);
    let padded = digits.len() > 1 && digits.starts_with('0');
    if !digits.is_empty() && !padded && digits.bytes().all(|b| b.is_ascii_digit()) {
        CliParamKind::Int
    } else if value == "true" || value == "false" {
        CliParamKind::Bool
    } else {
        CliParamKind::String
    }
}

fn header_name(name: &str) -> Option<String> {
    let lower = name.to_lowercase();
    let kept = lower != "cookie"
        && lower != "authorization"
        && (lower.contains("csrf") || lower.contains("xsrf"))
        && (1..=80).contains(&lower.len())
        && lower
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
    kept.then_some(lower)
}

/// A request header the site asks for on its own, as the flag it becomes: its name
/// in lower case. This includes library headers such as `x-requested-with`.
/// Session and sign-in headers get their values elsewhere.
fn header_flag(name: &str) -> Option<String> {
    let lower = name.to_lowercase();
    let own = lower.starts_with("x-") || lower == "idempotency-key";
    // The name goes into the curl script and a request line: letters, digits and `-`.
    let plain = (1..=80).contains(&lower.len())
        && lower
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    (own && plain && !secret_field(&lower) && header_name(&lower).is_none()).then_some(lower)
}

fn json_pointers(body: Option<&str>) -> Vec<String> {
    json_object(body.unwrap_or(""))
        .unwrap_or_default()
        .keys()
        .filter(|key| !secret_field(key))
        .take(12)
        .map(|key| format!("/{key}"))
        .collect()
}

fn looks_json(call: &CapturedCall) -> bool {
    if call
        .mime_type
        .as_deref()
        .is_some_and(|mime| mime.to_lowercase().contains("json"))
    {
        return true;
    }
    let body = js_trim(call.response_body.as_deref().unwrap_or(""));
    body.starts_with('{') || body.starts_with('[')
}

#[derive(Default)]
struct Cluster {
    method: String,
    origin: String,
    template: String,
    kind: CallKind,
    /// A call that ends was seen.
    answers: bool,
    multipart: bool,
    upload_fields: Record<bool>,
    body_types: BTreeMap<String, Kinds>,
    first_index: usize,
    count: usize,
    last_status: u16,
    is_json: bool,
    ids: Vec<String>,
    query: Record<CliParam>,
    json_body: Record<CliParam>,
    form_body: Record<CliParam>,
    header_flags: Record<CliParam>,
    /// A call carried `x-requested-with: XMLHttpRequest`.
    xhr: bool,
    session_headers: BTreeSet<String>,
    pointers: Vec<String>,
    raw_for_effect: String,
    /// A call that was no page load of the site's router ([`routed`]) was seen.
    scripted: bool,
    /// Query keys seen carrying a path parameter's value, and keys seen with any other
    /// value. Next.js sends a dynamic route segment as a query key too.
    path_copies: BTreeSet<String>,
    own_values: BTreeSet<String>,
}

fn add_fields<K: AsRef<str>, V: AsRef<str>>(
    target: &mut Record<CliParam>,
    fields: impl IntoIterator<Item = (K, V)>,
) {
    add_kinds(
        target,
        fields
            .into_iter()
            .map(|(key, value)| (key, param_kind(value.as_ref()))),
    );
}

/// Adds each field at the kind given. A field `target` has already was seen with that kind
/// too.
/// A field with a secret name stays a flag too: a client cannot sign in without a
/// password. Only the name is kept; no capture ever fills its value.
fn add_kinds<K: AsRef<str>>(
    target: &mut Record<CliParam>,
    fields: impl IntoIterator<Item = (K, CliParamKind)>,
) {
    for (key, kind) in fields {
        let key = key.as_ref();
        if key.is_empty() {
            continue;
        }
        let seen = CliParam::seen_as(kind);
        target
            .entry(key.to_owned())
            .and_modify(|known| known.see(seen))
            .or_insert(seen);
    }
}

/// Whether a GET's path names a page that shows a form: its last segment is a page
/// word (`create`, `create.json`) with no clear change behind it (`edit.delete`), no
/// other segment names a change ([`change_in_path`]), and the call has no `query` name. A
/// [`PLAIN_PAGE_WORDS`] word also needs no path parameter before it. `/cart/add/{id0}`,
/// `/cart/{id0}/add` and `/wishlist/add?id=1` act. A page the router fetched can also end
/// in a [`ROUTED_PAGE_WORDS`] word and have the [`PAGE_QUERY`] names.
fn page_path(path: &str, query: &[&str], routed: bool) -> bool {
    let path = path.strip_suffix('/').unwrap_or(path);
    let (head, last) = path.rsplit_once('/').unwrap_or(("", path));
    let stem = last.split('.').next().unwrap_or(last).to_ascii_lowercase();
    let stem = stem.as_str();
    // The build id of a Next.js data route is a prefix, not an object id.
    let own = head
        .strip_prefix("/_next/data/")
        .map_or(head, |rest| rest.split_once('/').map_or("", |(_, own)| own));
    let plain = PLAIN_PAGE_WORDS.contains(&stem) || (routed && ROUTED_PAGE_WORDS.contains(&stem));
    let page = ID_PAGE_WORDS.contains(&stem) || (plain && !own.contains('{'));
    let bare = query.iter().all(|key| routed && page_query(key));
    let words = words_of(&decoded(last));
    let clear = words.iter().any(|word| joined_change(word).is_some());
    bare && page && !clear && change_in_path(head).is_none()
}

/// The method decides first. A HEAD or OPTIONS call never acts. A GET is a write for
/// a GraphQL mutation or a word of a change ([`change_in_path`]), unless its path is a
/// [`page_path`]: a false write only asks before it runs, a false read runs it. Any other
/// method but POST, PUT, PATCH and DELETE is judged on the words alone. `page` is whether
/// the path is one.
fn effect_for(method: &str, template: &str, name: &str, raw: &str, page: bool) -> CliEffect {
    let upper = method.to_uppercase();
    let in_path = || change_in_path(template).or_else(|| del_in_path(template, raw));
    match upper.as_str() {
        "HEAD" | "OPTIONS" => CliEffect::Read,
        "GET" => {
            if acts(raw) || (in_path().is_some() && !page) {
                CliEffect::Write
            } else {
                CliEffect::Read
            }
        }
        "POST" | "PUT" | "PATCH" | "DELETE" => CliEffect::Write,
        _ if in_path().is_some() || dangerous_intent(name) || acts(raw) => CliEffect::Write,
        _ => CliEffect::Unknown,
    }
}

/// What a call of `command` with the values `given` does, judged as a captured call is
/// ([`effect_for`]), and a HEAD or an OPTIONS by its words too. [`CliCommand::effect`] is
/// not asked: a file can say anything there. Of a value that is a text only a part counts
/// ([`counted_at`]). `strict` is for a call that nobody named, sent among others: all of a text
/// counts, a word that only may name a change does too ([`may_change`]), and a page with a
/// form is a read only when it goes out with the mark of the site's router.
pub fn effect_of(command: &CliCommand, given: &Record<String>, strict: bool) -> CliEffect {
    let whole = path_sent(command);
    let (path, fixed) = whole.split_once('?').unwrap_or((whole.as_str(), ""));
    let sent = || given.iter().filter(|(_, value)| !value.is_empty());
    // What goes along and not what could: the router's mark makes a page only then. A value
    // of the path itself, as in `/posts/{id0}/edit`, and a header are no query.
    let along = sent()
        .map(|(name, _)| name.as_str())
        .filter(|name| !fills_slot(path, name) && !command.headers.contains_key(*name));
    let keys: Vec<&str> = query_keys(fixed)
        .filter(|key| !key.is_empty())
        .chain(along)
        .collect();
    let page = page_path(path, &keys, routed(path, keys.iter().copied()))
        && (!strict || keys.contains(&"_rsc"));
    let mut raw = fixed.to_owned();
    for (name, value) in sent() {
        let value = counted_at(path, name, value, strict);
        raw.push_str(&format!("&{name}={value}"));
    }
    if strict && (may_change(path) || may_change(&raw)) {
        return CliEffect::Write;
    }
    // Many servers run what a GET does for a HEAD too.
    let method = match command.method.to_ascii_uppercase().as_str() {
        "HEAD" | "OPTIONS" => "GET",
        _ => command.method.as_str(),
    };
    effect_for(method, path, &command.name, &raw, page)
}

/// The fields of a captured request body.
enum PostBody {
    Form(Vec<(String, String)>),
    /// Top-level entries of a JSON object: the text of each value (None for a null,
    /// an object or an array) and the kind its JSON type gives.
    Json(Vec<(String, Option<String>, CliParamKind)>),
    /// Its parts are no `name=value` pairs, and a file's bytes would read as names.
    Multipart,
    /// A body that is not a field map, and its type when it is JSON.
    Other(Kinds),
    Empty,
}

fn content_type(headers: Option<&Record<String>>) -> &str {
    headers
        .into_iter()
        .flatten()
        .find(|(key, _)| key.to_lowercase() == "content-type")
        .map_or("", |(_, value)| value.as_str())
}

fn read_post(post: &str, headers: Option<&Record<String>>, kind: CallKind) -> PostBody {
    let content_type = content_type(headers);
    let is = |media: &str| {
        content_type
            .trim_start()
            .to_ascii_lowercase()
            .starts_with(media)
    };
    // Also when the capture does not have the body: a file can be too large for it.
    if is("multipart/") {
        return PostBody::Multipart;
    }
    if post.is_empty() {
        return PostBody::Empty;
    }
    // A page's form that is sent as plain text writes its values without any escape.
    if kind == CallKind::Form && is("text/plain") {
        return PostBody::Other(Kinds::default());
    }
    // A form that does not say so. In a body that says it is something else, such as XML or
    // a file, all before the first `=` would read as a name.
    // shortcut: fields that a page sent as `text/plain` count as a form; keep the media type
    // of a form too when a site needs it.
    let may_be_form = is("text/plain") || media_type(content_type).is_none();
    if content_type.contains(FORM)
        || (may_be_form && !js_trim(post).starts_with(['{', '[']) && post.contains('='))
    {
        // `new URLSearchParams(text)` skips one leading "?".
        let pairs = post.strip_prefix('?').unwrap_or(post);
        return PostBody::Form(
            form_urlencoded::parse(pairs.as_bytes())
                .into_owned()
                .collect(),
        );
    }
    match json_object(post) {
        Some(entries) => PostBody::Json(
            entries
                .iter()
                .map(|(key, raw)| (key.clone(), json_scalar_text(raw), json_kind(raw)))
                .collect(),
        ),
        None => {
            let says_json = media_type(content_type).is_some_and(|media| media.ends_with("json"));
            // `12` in a plain text is a text, and in a body that says it is JSON a number.
            let kinds = serde_json::from_str::<&RawValue>(post)
                .map(json_kind)
                .ok()
                .filter(|kind| says_json || *kind == CliParamKind::Array)
                .map_or_else(Kinds::default, Kinds::of);
            PostBody::Other(kinds)
        }
    }
}

/// The names of the parts of the multipart form `post`, and whether each is a file.
fn upload_fields(post: &str) -> Vec<(String, bool)> {
    static NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?im)^content-disposition:\s*form-data\s*;\s*name="([^"\r\n]+)"(\s*;\s*filename)?"#,
        )
        .expect("a valid pattern")
    });
    let boundary = post.lines().next().unwrap_or_default();
    if !boundary.starts_with("--") {
        return Vec::new();
    }
    // A part is its headers, an empty line and what was typed, which is not looked at.
    post.split(&format!("\n{boundary}"))
        .filter_map(|part| NAME_RE.captures(part.split_once("\r\n\r\n")?.0))
        .map(|found| (found[1].to_owned(), found.get(2).is_some()))
        .collect()
}

fn absorb(cluster: &mut Cluster, call: &CapturedCall, url: &Url, path_values: &[&str]) {
    cluster.count += 1;
    cluster.kind = cluster.kind.max(call.kind);
    cluster.answers |= !call.kind.is_open_ended();
    if !call.held {
        cluster.last_status = call.status.unwrap_or(cluster.last_status);
    }
    cluster.ids.push(call.request_id.clone());
    if looks_json(call) {
        cluster.is_json = true;
    }
    add_fields(&mut cluster.query, url.query_pairs());
    for (key, value) in url.query_pairs() {
        let seen = if path_values.contains(&value.as_ref()) {
            &mut cluster.path_copies
        } else {
            &mut cluster.own_values
        };
        seen.insert(key.into_owned());
    }
    let headers = call.request_headers.as_ref();
    for name in headers.into_iter().flat_map(|headers| headers.keys()) {
        if let Some(kept) = header_name(name) {
            cluster.session_headers.insert(kept);
        }
    }
    // The XHR mark becomes a fixed header; any other value of it stays a flag.
    let captured = headers.into_iter().flatten();
    cluster.xhr |= captured.clone().any(|(name, value)| xhr_mark(name, value));
    add_fields(
        &mut cluster.header_flags,
        captured
            .filter(|(name, value)| !xhr_mark(name, value))
            .filter_map(|(name, _)| Some((header_flag(name)?, ""))),
    );
    // The names of an error say nothing of the answer.
    let answer = call.response_body.as_deref();
    let refused = call.status.is_some_and(|status| status >= 400);
    let pointers = json_pointers(answer.filter(|_| !refused));
    if pointers.len() > cluster.pointers.len() {
        cluster.pointers = pointers;
    }
    let post = call.request_post_data.as_deref().unwrap_or("");
    let search = url.query().filter(|query| !query.is_empty());
    cluster.raw_for_effect.push('\n');
    let query = search.unwrap_or_default();
    let routed = routed(&cluster.template, query_keys(query));
    cluster.scripted |= !routed;
    // Where a page goes back to (`/login?next=/cart/add`) is no act of the page.
    let page = routed && page_path(&cluster.template, &[], routed);
    for pair in query.split('&') {
        if !(page && query_keys(pair).all(page_query)) {
            cluster.raw_for_effect.push('&');
            cluster.raw_for_effect.push_str(pair);
        }
    }
    cluster.raw_for_effect.push('\n');
    cluster.raw_for_effect.push_str(post);
    match read_post(post, headers, call.kind) {
        PostBody::Multipart => {
            cluster.multipart = true;
            for (name, file) in upload_fields(post) {
                *cluster.upload_fields.entry(name).or_default() |= file;
            }
        }
        PostBody::Form(pairs) => add_fields(&mut cluster.form_body, pairs),
        PostBody::Json(entries) => {
            see_body(cluster, headers, Kinds::of(CliParamKind::Object));
            add_kinds(
                &mut cluster.json_body,
                entries.into_iter().map(|(key, _, kind)| (key, kind)),
            );
        }
        // A body that is not a field map stays out of the flags.
        PostBody::Other(kinds) => see_body(cluster, headers, kinds),
        PostBody::Empty => {}
    }
}

/// Notes the media type of a body with the JSON types `kinds`. One that names none is taken
/// for JSON where it reads as JSON, and for bytes otherwise, as the standard of HTTP says.
fn see_body(cluster: &mut Cluster, headers: Option<&Record<String>>, kinds: Kinds) {
    let unnamed = if kinds.is_empty() {
        "application/octet-stream"
    } else {
        JSON
    };
    let media = media_type(content_type(headers)).unwrap_or_else(|| unnamed.to_owned());
    let known = cluster.body_types.entry(media).or_default();
    *known = known.with(kinds);
}

/// The description of a command. A stream or a socket may have no status (0).
pub(crate) fn observed(method: &str, calls: usize, last_status: u16) -> String {
    match last_status {
        0 => format!("Observed {method} {calls} time(s), no status."),
        _ => format!("Observed {method} {calls} time(s), last status {last_status}."),
    }
}

/// The path flags of `template`: one required string for each placeholder.
pub(crate) fn path_params(template: &str) -> Record<CliParam> {
    js_key_order(
        PLACEHOLDER_RE
            .captures_iter(template)
            .filter_map(|found| found.get(1))
            .filter(|key| !secret_field(key.as_str()))
            .map(|key| {
                let param = CliParam::new(CliParamKind::String, true);
                (key.as_str().to_owned(), param)
            })
            .collect(),
    )
}

/// Err is the message of the error the TypeScript throws: `baseUrl`, or the
/// origin the site name would come from, is not a URL.
pub fn compile_cli(calls: &[CapturedCall], opts: &CompileOptions) -> Result<CliData, String> {
    compile_counted(calls, opts).map(|(data, _)| data)
}

/// [`compile_cli`], and the request ids of each command that its limit left out.
pub fn compile_counted(
    calls: &[CapturedCall],
    opts: &CompileOptions,
) -> Result<(CliData, Vec<Vec<String>>), String> {
    compile_shaped(calls, opts, limit_of(opts.limit)).map(|(data, _, left_out)| (data, left_out))
}

/// What a compile gives: the CLI, the shape ([`fold_shape`]) of each compiled call that has
/// one by request id, and the request ids of each command past the limit.
type Compiled = (CliData, HashMap<String, String>, Vec<Vec<String>>);

/// [`compile_cli`] with all it knows. Each answer is parsed for its shape once, and the
/// shelf takes it from here. `limit` is the most commands it returns, whatever `opts` says.
pub(crate) fn compile_shaped(
    calls: &[CapturedCall],
    opts: &CompileOptions,
    limit: usize,
) -> Result<Compiled, String> {
    const INVALID_URL: &str = "Invalid URL";
    let origin_filter = match non_empty(&opts.base_url) {
        Some(base_url) => Some(
            Url::parse(base_url)
                .map_err(|_| INVALID_URL)?
                .origin()
                .ascii_serialization(),
        ),
        None => None,
    };
    let members = numbered_members(calls);
    // The calls to compile with their template, then value siblings folded together.
    let mut kept: Vec<(usize, &CapturedCall, Url, String, String, String, String)> = Vec::new();
    for (index, call) in calls.iter().enumerate() {
        if js_trim(&call.request_id).is_empty() {
            continue;
        }
        let Ok(url) = Url::parse(&call.url) else {
            continue;
        };
        let origin = url.origin().ascii_serialization();
        if origin_filter.as_ref().is_some_and(|only| *only != origin) {
            continue;
        }
        let resource_type = call.resource_type.as_deref().unwrap_or("").to_lowercase();
        let path = pathname(&url);
        let dropped = DROPPED_TYPES.contains(&resource_type.as_str())
            && !(resource_type == "script"
                && jsonp_script(
                    &call.method,
                    &url,
                    call.mime_type.as_deref(),
                    call.response_body.as_deref(),
                ));
        // A form, a file, a stream or a socket was told by its request and answer: the
        // type and the name of its address say nothing more.
        if call.kind.is_call() && (dropped || fetched_asset(&call.method, &path, &call.url)) {
            continue;
        }
        let method = if call.method.is_empty() {
            "GET"
        } else {
            &call.method
        }
        .to_uppercase();
        if !is_http_method(&method) {
            continue;
        }
        let template = templify(if path.is_empty() { "/" } else { &path }, &origin, &members);
        kept.push((index, call, url, origin, path, method, template));
    }
    let mut by_id: HashMap<String, String> = HashMap::new();
    let folded = {
        // The newest shape of each method, origin and template.
        let mut shapes: IndexMap<(&str, &str, &str), Option<String>> = IndexMap::new();
        for (_, call, _, origin, _, method, template) in &kept {
            let shape = shapes.entry((method, origin, template)).or_default();
            if let Some(newer) = fold_shape(method, call) {
                by_id.insert(call.request_id.clone(), newer.clone());
                *shape = Some(newer);
            }
        }
        let groups: Vec<String> = shapes.keys().map(|(m, o, _)| format!("{m} {o}")).collect();
        let rows: Vec<(&str, &str, Option<&str>)> = shapes
            .iter()
            .zip(&groups)
            .map(|((key, shape), group)| (group.as_str(), key.2, shape.as_deref()))
            .collect();
        let folds = fold_values(&rows);
        shapes
            .keys()
            .zip(folds)
            .filter_map(|(key, fold)| {
                Some((
                    (key.0.to_owned(), key.1.to_owned(), key.2.to_owned()),
                    template_of(&fold?),
                ))
            })
            .collect::<BTreeMap<_, _>>()
    };
    let mut groups: IndexMap<String, Cluster> = IndexMap::new();
    for (index, call, url, origin, path, method, template) in kept {
        let template = folded
            .get(&(method.clone(), origin.clone(), template.clone()))
            .cloned()
            .unwrap_or(template);
        let cluster = groups
            .entry(format!("{method} {origin} {template}"))
            .or_insert_with(|| Cluster {
                method,
                origin,
                template,
                first_index: index,
                ..Cluster::default()
            });
        absorb(
            cluster,
            call,
            &url,
            &copied_values(&path, &cluster.template),
        );
    }

    let mut clusters: Vec<Cluster> = groups.into_values().collect();
    let mut left_out = Vec::new();
    if clusters.len() > limit {
        clusters.sort_by(|a, b| {
            b.is_json
                .cmp(&a.is_json)
                .then(a.first_index.cmp(&b.first_index))
        });
        let past = clusters.split_off(limit).into_iter();
        left_out.extend(past.map(|cluster| cluster.ids));
    } else {
        clusters.sort_by_key(|cluster| cluster.first_index);
    }

    let base = match origin_filter {
        Some(origin) => origin,
        None => clusters
            .first()
            .map(|cluster| cluster.origin.clone())
            .unwrap_or_default(),
    };
    let site = slug_site(match non_empty(&opts.site) {
        Some(site) => site,
        None if base.is_empty() => "site",
        // `new URL(base).host`. An origin is `scheme://host[:port]`, or "null"
        // for a file: or data: URL, which does not parse.
        None => base.split_once("://").ok_or(INVALID_URL)?.1,
    });
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut commands = Vec::new();
    for mut cluster in clusters {
        if cluster.ids.is_empty() {
            continue;
        }
        // A key that only ever copied a path parameter adds nothing to the path flag.
        let (copies, own) = (&cluster.path_copies, &cluster.own_values);
        cluster
            .query
            .retain(|key, _| !copies.contains(key) || own.contains(key));
        // The effect is judged on the derived name, so a friendly name chosen by
        // the caller can never turn a write into a read.
        let derived = slugify(&cluster.method, &cluster.template);
        let mut name = chosen_name(&cluster.ids, opts.names.as_ref());
        if name.is_empty() {
            name.clone_from(&derived);
        }
        while used.contains(&name) {
            name.push_str("-x");
        }
        used.insert(name.clone());
        let query: Vec<&str> = cluster.query.keys().map(String::as_str).collect();
        let page = page_path(&cluster.template, &query, !cluster.scripted);
        let params = path_params(&cluster.template);
        let fields = |fields: Record<CliParam>| {
            let fields = js_key_order(fields);
            (!fields.is_empty()).then_some(fields)
        };
        let body = CliBody {
            json: fields(cluster.json_body),
            form: fields(cluster.form_body),
        };
        let mut command = CliCommand {
            name,
            desc: observed(&cluster.method, cluster.count, cluster.last_status),
            effect: effect_for(
                &cluster.method,
                &cluster.template,
                &derived,
                &cluster.raw_for_effect,
                page,
            ),
            method: cluster.method,
            path: cluster.template,
            origin: Some(cluster.origin).filter(|origin| *origin != base),
            also_called: cluster.kind.is_open_ended() && cluster.answers,
            multipart: cluster.multipart,
            upload_fields: cluster.upload_fields,
            body_types: BTreeMap::new(),
            kind: cluster.kind,
            messages: None,
            evidence_request_ids: cluster.ids,
            params,
            query: js_key_order(cluster.query),
            fixed_headers: (cluster.xhr && !cluster.header_flags.contains_key(REQUESTED_WITH))
                .then(|| (REQUESTED_WITH.to_owned(), XHR.to_owned()))
                .into_iter()
                .collect(),
            headers: js_key_order(cluster.header_flags),
            body: Some(body).filter(|body| *body != CliBody::default()),
            session_headers: cluster.session_headers.into_iter().collect(),
            response_pointers: cluster.pointers,
            extract: None,
        };
        command.set_body_types(cluster.body_types);
        commands.push(command);
    }

    let data = CliData {
        title: non_empty(&opts.title).unwrap_or(&site).to_owned(),
        site,
        base_url: base,
        commands,
        writes: false,
    };
    Ok((data, by_id, left_out))
}

pub(crate) fn json_fields(command: &CliCommand) -> Option<&Record<CliParam>> {
    command.body.as_ref()?.json.as_ref()
}

pub(crate) fn form_fields(command: &CliCommand) -> Option<&Record<CliParam>> {
    command.body.as_ref()?.form.as_ref()
}

/// The body a call sends. A command that pages called with JSON and with a form takes both,
/// and one call sends one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    Json,
    Form,
}

/// The body a call of `command` with `inputs` sends: the form when a flag was given that
/// only the form has, and JSON when it has both and no flag tells. `Err` when the flags
/// given are of both.
pub fn body_kind(
    command: &CliCommand,
    inputs: &Record<String>,
) -> Result<Option<BodyKind>, String> {
    let (json, form) = (json_fields(command), form_fields(command));
    let some = |fields: Option<&Record<CliParam>>| fields.is_some_and(|fields| !fields.is_empty());
    if !(some(json) && some(form)) {
        let form = some(form).then_some(BodyKind::Form);
        return Ok(some(json).then_some(BodyKind::Json).or(form));
    }
    // A name that the URL or a header has too says nothing of the body.
    let elsewhere = |name: &String| {
        [&command.params, &command.query, &command.headers]
            .iter()
            .any(|flags| flags.contains_key(name))
    };
    let only = |of: Option<&Record<CliParam>>, not: Option<&Record<CliParam>>| {
        let given = |name: &&String| inputs.get(*name).is_some_and(|value| !value.is_empty());
        of.into_iter()
            .flat_map(|fields| fields.keys())
            .filter(given)
            .find(|name| !elsewhere(name) && !not.is_some_and(|fields| fields.contains_key(*name)))
            .cloned()
    };
    match (only(json, form), only(form, json)) {
        (Some(json), Some(form)) => Err(format!(
            "{json} goes into a JSON body and {form} into a form, and one call sends one body. Give the flags of one of them."
        )),
        (None, Some(_)) => Ok(Some(BodyKind::Form)),
        _ => Ok(Some(BodyKind::Json)),
    }
}

fn flag_lines(command: &CliCommand) -> Vec<String> {
    let groups = [
        ("path", Some(&command.params)),
        ("header", Some(&command.headers)),
        ("query", Some(&command.query)),
        ("json", json_fields(command)),
        ("form", form_fields(command)),
    ];
    let mut lines = Vec::new();
    for (prefix, fields) in groups {
        for (name, param) in fields.into_iter().flatten() {
            let required = if param.required { " required" } else { "" };
            lines.push(format!("  --{name} {}{required} {prefix}", param.seen()));
        }
    }
    lines
}

pub fn command_flag_names(command: &CliCommand) -> Vec<&str> {
    command
        .params
        .keys()
        .chain(command.headers.keys())
        .chain(command.query.keys())
        .chain(
            json_fields(command)
                .into_iter()
                .flat_map(|fields| fields.keys()),
        )
        .chain(
            form_fields(command)
                .into_iter()
                .flat_map(|fields| fields.keys()),
        )
        .map(String::as_str)
        .collect()
}

/// A flag value safe to show in the panel. Secrets and cookies never qualify.
fn safe_flag_value(value: &str) -> Option<&str> {
    let trimmed = js_trim(value);
    let safe = !trimmed.is_empty()
        && utf16_len(trimmed) <= 500
        && scrub_secrets(trimmed) == trimmed
        && !has_control(trimmed);
    safe.then_some(trimmed)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapturedFlagSource {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_post_data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_headers: Option<Record<String>>,
}

/// The name and what stands after it in a `{name}`, `{name}.ext` or `{name}:method` path
/// segment.
fn placeholder_name(seg: &str) -> Option<(&str, &str)> {
    let (name, suffix) = seg.strip_prefix('{')?.split_once('}')?;
    (!name.is_empty() && (suffix.is_empty() || suffix.starts_with(['.', ':'])))
        .then_some((name, suffix))
}

/// Flag values still visible on the captured call. Used to fill the call example
/// in the panel. Not written onto the saved command.
pub fn captured_flag_values(command: &CliCommand, calls: &[CapturedFlagSource]) -> Record<String> {
    let names = command_flag_names(command);
    let mut out: Record<String> = Record::new();
    let mut take = |key: &str, value: &str| {
        // A header flag is never filled: the value of a header is often a key or a
        // token, and it is the caller's to give.
        if !names.contains(&key)
            || command.headers.contains_key(key)
            || out.contains_key(key)
            || secret_field(key)
        {
            return;
        }
        if let Some(safe) = safe_flag_value(value) {
            out.insert(key.to_owned(), safe.to_owned());
        }
    };
    let template_segs: Vec<&str> = command.path.split('/').collect();
    for call in calls {
        let Ok(url) = Url::parse(&call.url) else {
            continue;
        };
        let path = pathname(&url);
        let path_segs: Vec<&str> = path.split('/').collect();
        if template_segs.len() == path_segs.len() {
            for (template, seg) in template_segs.iter().zip(&path_segs) {
                if let Some((name, suffix)) = placeholder_name(template)
                    && let Some(seg) = seg.strip_suffix(suffix)
                {
                    // A broken escape stays as the raw segment.
                    let decoded = decode_uri_component(seg).unwrap_or_else(|| seg.to_owned());
                    take(name, &decoded);
                }
            }
        }
        for (key, value) in url.query_pairs() {
            take(&key, &value);
        }
        let post = call.request_post_data.as_deref().unwrap_or("");
        match read_post(post, call.request_headers.as_ref(), CallKind::Call) {
            PostBody::Form(pairs) => {
                for (key, value) in pairs {
                    take(&key, &value);
                }
            }
            PostBody::Json(entries) => {
                for (key, value, kind) in entries {
                    let Some(value) = value else {
                        continue;
                    };
                    let field = json_fields(command).and_then(|fields| fields.get(&key));
                    let read = field.and_then(|field| field.json_value(&value));
                    // A text that would go out as another type says that it is one.
                    let typed = kind == CliParamKind::String
                        && field.is_some_and(|field| !field.has_one_type())
                        && read.is_some_and(|value| !value.is_string());
                    if typed {
                        take(&key, &format!("\"{value}\""));
                    } else {
                        take(&key, &value);
                    }
                }
            }
            // A body that is not a field map adds no example values.
            PostBody::Multipart | PostBody::Other(_) | PostBody::Empty => {}
        }
    }
    js_key_order(out)
}

#[derive(Serialize)]
struct RunExample<'a> {
    id: &'a str,
    command: &'a str,
    inputs: Record<&'a str>,
}

/// The cli_run object for one command. Blank flags stay empty strings. No cookies.
pub fn cli_run_example(id: &str, command: &CliCommand, inputs: &Record<String>) -> String {
    let filled = command_flag_names(command)
        .into_iter()
        .map(|name| (name.to_owned(), inputs.get(name).map_or("", String::as_str)))
        .collect();
    let example = RunExample {
        id,
        command: &command.name,
        inputs: js_key_order(filled),
    };
    serde_json::to_string_pretty(&example).unwrap_or_default()
}

fn on_off(writes: bool) -> &'static str {
    if writes { "on" } else { "off" }
}

pub fn describe_cli(data: &CliData, command_name: Option<&str>) -> String {
    let command_name = command_name.filter(|name| !name.is_empty());
    let commands: Vec<&CliCommand> = data
        .commands
        .iter()
        .filter(|command| command_name.is_none_or(|name| command.name == name))
        .collect();
    let mut lines = vec![
        format!("{}  {}", data.site, data.base_url),
        format!("writes: {}", on_off(data.writes)),
        String::new(),
    ];
    if let Some(name) = command_name
        && commands.is_empty()
    {
        let available: Vec<&str> = data.commands.iter().map(|c| c.name.as_str()).collect();
        lines.push(format!("Unknown action: {name}"));
        lines.push(format!("Available actions: {}", available.join(", ")));
        return lines.join("\n");
    }
    for command in commands {
        lines.push(command.name.clone());
        lines.push(format!(
            "  {} {}{}",
            command.method,
            command.base_url(""),
            command.path
        ));
        if !command.kind.is_call() {
            lines.push(format!("  kind: {}", command.kind));
        }
        if let Some(messages) = &command.messages {
            lines.push(format!(
                "  messages: {} sent and {} received",
                messages.sent, messages.received
            ));
            let fields = |way: &str, fields: &Record<CliParamKind>| -> Vec<String> {
                let line = |(name, kind)| format!("    {way} {name} {kind}");
                fields.iter().map(line).collect()
            };
            lines.extend(fields("sent", &messages.sent_fields));
            lines.extend(fields("received", &messages.received_fields));
        }
        lines.push(format!("  effect: {}", saved_effect(command)));
        if let Some(extract) = &command.extract {
            lines.push(format!(
                "  extract: {}  limit {}",
                extract.selector, extract.limit
            ));
            for field in &extract.fields {
                let how = match non_empty(&field.attr) {
                    Some(attr) => format!("attr {attr}"),
                    None => "text".to_owned(),
                };
                let selector = non_empty(&field.selector)
                    .map(|selector| format!(" {selector}"))
                    .unwrap_or_default();
                lines.push(format!("    {} {how}{selector}", field.name));
            }
        }
        lines.extend(flag_lines(command));
        if !command.session_headers.is_empty() {
            lines.push(format!(
                "  session headers: {}",
                command.session_headers.join(", ")
            ));
        }
        // A record read back from disk has no request ids: they belong to the session.
        if !command.evidence_request_ids.is_empty() {
            lines.push(format!(
                "  evidence: {}",
                command.evidence_request_ids.join(", ")
            ));
        }
        lines.push(String::new());
    }
    lines.join("\n")
}

/// Whether `method` is one an API call is made with. Any other text is left out of
/// a CLI and of its curl lines, where it would be shell words.
fn is_http_method(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "TRACE"
    )
}

/// The `sh` variable that holds the flag `name`: `flag_` and the name with `_` for
/// any character but a letter or a digit, so `page-size` is `flag_page_size`. The
/// prefix keeps it off every name the shell or the script sets, as `_`, `PATH`,
/// `IFS` or `BASE`. A name without a letter or a digit is named by its bytes in
/// hex, so `-` is `flag_2d`.
fn shell_variable(name: &str) -> String {
    let cut: String = if name.chars().any(|c| c.is_ascii_alphanumeric()) {
        name.chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect()
    } else {
        name.bytes().map(|byte| format!("{byte:02x}")).collect()
    };
    format!("flag_{cut}")
}

/// The `sh` variable of each flag of `command` by the name of the flag: [`shell_variable`],
/// and with `_2`, `_3` and on where a flag of another name has it already, so `user-id` and
/// `user_id` hold a value each. The flags of the URL come first and keep the plain name.
fn shell_variables(command: &CliCommand) -> Record<String> {
    let mut variables: Record<String> = Record::new();
    let of_url = command.params.keys().chain(command.query.keys());
    for name in of_url
        .map(String::as_str)
        .chain(command_flag_names(command))
    {
        if variables.contains_key(name) {
            continue;
        }
        let first = shell_variable(name);
        let mut variable = first.clone();
        let mut n = 1;
        while variables.values().any(|taken| *taken == variable) {
            n += 1;
            variable = format!("{first}_{n}");
        }
        variables.insert(name.to_owned(), variable);
    }
    variables
}

/// The function a curl line fills its URL with: a value byte by byte, where a letter, a
/// digit, `-`, `.`, `_` and `~` stay and every other byte is percent-encoded. It needs `od`
/// and `awk` alone, and `sh`, `bash`, `zsh` and `dash` read it. The value is an argument and
/// the text `od` reads, so nothing of it runs.
const URL_ENCODE: &str = r#"url_encode() { printf %s "${1-}" | od -An -v -tu1 | awk '{for(i=1;i<=NF;i++)printf(($i>47&&$i<58||$i>64&&$i<91||$i>96&&$i<123||$i==45||$i==46||$i==95||$i==126)?"%c":"%%%02X",$i+0)}'; }"#;

/// Text of the URL itself for the inside of its double quotes. An interactive `bash` or
/// `zsh` reads a `!` there as a command of its history, so it is percent-encoded.
fn url_text(text: &str) -> String {
    double_quote_safe(text).replace('!', "%21")
}

/// The value of `variable` for the inside of the double-quoted URL of a curl line.
fn url_value(variable: &str) -> String {
    format!("$(url_encode \"${variable}\")")
}

/// `path` for the inside of the double-quoted URL of a curl line: each `{name}` as the
/// [encoded](url_value) value of its shell variable (see [`shell_variables`]), and the rest
/// as text. The variable is made from the name before anything is escaped, so no text of a
/// capture becomes an expansion.
fn curl_path(path: &str, variables: &Record<String>) -> String {
    let path = encode_controls(path);
    let mut quoted = String::with_capacity(path.len());
    let mut rest = 0;
    for captures in PLACEHOLDER_RE.captures_iter(&path) {
        let (Some(whole), Some(name)) = (captures.get(0), captures.get(1)) else {
            continue;
        };
        quoted.push_str(&url_text(&path[rest..whole.start()]));
        // A name that is no flag of the command, as a secret one, has its plain variable.
        let variable = variables
            .get(name.as_str())
            .cloned()
            .unwrap_or_else(|| shell_variable(name.as_str()));
        quoted.push_str(&url_value(&variable));
        rest = whole.end();
    }
    quoted.push_str(&url_text(&path[rest..]));
    quoted
}

/// `path` with each control character percent-encoded, as a URL holds it: a line
/// break stays inside the quoted URL of its curl line.
fn encode_controls(path: &str) -> String {
    let mut encoded = String::with_capacity(path.len());
    for c in path.chars() {
        if c.is_control() {
            let mut bytes = [0u8; 4];
            for byte in c.encode_utf8(&mut bytes).bytes() {
                encoded.push_str(&format!("%{byte:02X}"));
            }
        } else {
            encoded.push(c);
        }
    }
    encoded
}

/// `text` for a `#` line: a line break in it would start a line of its own.
fn comment_safe(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// `text` as one `sh` word in single quotes: a quote in it cannot close the word.
pub fn single_quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// `text` for the inside of a double-quoted `sh` word: `$`, a backtick, `"` and `\`
/// stay text.
fn double_quote_safe(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '$' | '`' | '"' | '\\') {
            safe.push('\\');
        }
        safe.push(c);
    }
    safe
}

/// The text `literal` and then the value of `variable`, as one `sh` word: the text in single
/// quotes and the variable in double quotes beside it, since a shell replaces no variable
/// inside single quotes. Neither the text nor the value is run.
fn before_variable(literal: &str, variable: &str) -> String {
    format!("{}\"${variable}\"", single_quoted(literal))
}

/// Whether a flag of a JSON body is a text and nothing else.
fn is_text(param: &CliParam) -> bool {
    param.has_one_type() && param.kind == CliParamKind::String
}

/// The JSON object of `fields` as one `sh` word. A text value stands in the quotes of its
/// JSON text, every other flag takes a complete JSON value.
fn json_word(fields: &Record<CliParam>, variables: &Record<String>) -> String {
    let mut word = String::new();
    let mut literal = String::from("{");
    for (at, (name, param)) in fields.iter().enumerate() {
        let comma = if at == 0 { "" } else { "," };
        let quote = if is_text(param) { "\"" } else { "" };
        // The name as JSON writes it: a quote or a line break in it is escaped.
        let key = Value::from(name.as_str());
        literal.push_str(&format!("{comma}{key}:{quote}"));
        word.push_str(&before_variable(&literal, &variables[name]));
        quote.clone_into(&mut literal);
    }
    literal.push('}');
    word + &single_quoted(&literal)
}

pub fn export_curl(data: &CliData) -> String {
    let mut lines = vec![
        comment_safe(&format!("# {} {}", data.site, data.base_url)),
        format!("# writes: {}", on_off(data.writes)),
        "# BASE is the site origin. Flags are placeholders. Captured secrets are not included."
            .to_owned(),
        "# UA is your client's User-Agent, e.g. \"my-tool/1.0 (you@example.com)\". Some APIs require one."
            .to_owned(),
    ];
    let mut json_params = data.commands.iter().filter_map(json_fields).flatten();
    if json_params.any(|(_, param)| is_text(param)) {
        lines.push(
            r#"# Escape the value of a JSON text field: \" for a double quote, \\ for a backslash, \n for a line break."#
                .to_owned(),
        );
    }
    let in_url =
        |command: &CliCommand| !command.query.is_empty() || PLACEHOLDER_RE.is_match(&command.path);
    if data.commands.iter().any(in_url) {
        lines.push(
            "# url_encode writes a value into the URL, so give each value as it is. Define it first, like BASE and UA."
                .to_owned(),
        );
        lines.push(URL_ENCODE.to_owned());
    }
    lines.push(String::new());
    for command in data
        .commands
        .iter()
        .filter(|command| is_http_method(&command.method))
    {
        let variables = shell_variables(command);
        let path = curl_path(&command.path, &variables);
        let query = command
            .query
            .keys()
            .map(|name| {
                format!(
                    "{}={}",
                    url_text(&encode_uri_component(name)),
                    url_value(&variables[name])
                )
            })
            .collect::<Vec<_>>()
            .join("&");
        let question = if query.is_empty() { "" } else { "?" };
        let base = match &command.origin {
            Some(origin) => url_text(origin),
            None => "$BASE".to_owned(),
        };
        let url = format!("{base}{path}{question}{query}");
        let json = json_fields(command).filter(|fields| !fields.is_empty());
        // curl encodes each value, so a `&` or a `+` in one stays part of it.
        let form: String = form_fields(command)
            .into_iter()
            .flat_map(|fields| fields.keys())
            .map(|name| {
                let field = format!("{}=", encode_uri_component(name));
                let word = before_variable(&field, &variables[name]);
                format!(" --data-urlencode {word}")
            })
            .collect();
        let extra = match json {
            Some(json) => format!(
                " -H {} --data {}",
                single_quoted(&format!(
                    "content-type: {}",
                    command.content_type(BodyKind::Json)
                )),
                json_word(json, &variables)
            ),
            None => form.clone(),
        };
        // A fixed header goes out as it is, a header flag as the header of its name.
        let headers: String = command
            .fixed_headers
            .iter()
            .map(|(name, value)| single_quoted(&format!("{name}: {value}")))
            .chain(
                command
                    .headers
                    .keys()
                    .map(|name| before_variable(&format!("{name}: "), &variables[name])),
            )
            .map(|word| format!(" -H {word}"))
            .collect();
        lines.push(comment_safe(&format!(
            "# {}  {} {}{}  {}",
            command.name,
            command.method,
            command.base_url(""),
            command.path,
            command.effect
        )));
        if let Some(extract) = &command.extract {
            let names: Vec<&str> = extract.fields.iter().map(|f| f.name.as_str()).collect();
            lines.push(comment_safe(&format!(
                "# reads {}: {}",
                extract.limit,
                names.join(", ")
            )));
            lines.push(comment_safe(&format!("# selector: {}", extract.selector)));
        }
        let several: Vec<&str> = json
            .into_iter()
            .flatten()
            .filter(|(_, param)| !param.has_one_type())
            .map(|(name, _)| name.as_str())
            .collect();
        if !several.is_empty() {
            lines.push(comment_safe(&format!(
                "# Give a whole JSON value (12, \"text\", null) for: {}",
                several.join(", ")
            )));
        }
        if json.is_some() && !form.is_empty() {
            lines.push(comment_safe(&format!(
                "# It takes a form too. In place of the content type and --data:{form}"
            )));
        }
        for (media, kinds) in command.sent_as() {
            if json.is_none() || !kinds.has(CliParamKind::Object) {
                lines.push(format!(
                    "# Pages sent a body without named fields. Add it with -H 'content-type: {media}' --data-binary."
                ));
            }
        }
        if command.multipart_only() {
            lines.push("# It sends a multipart form. Add each field with -F.".to_owned());
        } else if command.multipart {
            lines.push(
                "# It takes a multipart form too: each field with -F in place of --data."
                    .to_owned(),
            );
        }
        if command.kind == CallKind::WebSocket && !command.answers() {
            lines.push("# A WebSocket. curl does not open it, a WebSocket client does.".to_owned());
            lines.push(String::new());
            continue;
        }
        // Without `-N` curl holds the lines of a stream back.
        let unbuffered = if command.kind == CallKind::EventStream {
            " -N"
        } else {
            ""
        };
        // Without the function the URL would lack its values and still be sent.
        let guard = match in_url(command) {
            true => "url_encode && ",
            false => "",
        };
        // With `-X HEAD` curl waits for the body that a HEAD never gets, and fails. It takes
        // no body to send beside `--head`.
        let method = if command.method.eq_ignore_ascii_case("HEAD") && extra.is_empty() {
            "--head".to_owned()
        } else {
            format!("-X {}", command.method)
        };
        lines.push(format!(
            "{guard}curl -sS{unbuffered} -A \"$UA\" {method} \"{url}\"{headers}{extra}"
        ));
        lines.push(String::new());
    }
    lines.join("\n")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltCliRequest {
    pub url: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// The header flags that have a value, by header name.
    #[serde(default, skip_serializing_if = "Record::is_empty")]
    pub headers: Record<String>,
}

/// `URLSearchParams.set`: the first pair of that name takes the value and the
/// later ones go; a new name is appended.
fn set_pair(pairs: &mut Vec<(String, String)>, name: &str, value: &str) {
    let mut found = false;
    pairs.retain_mut(|(key, current)| {
        if key != name {
            return true;
        }
        if found {
            return false;
        }
        found = true;
        value.clone_into(current);
        true
    });
    if !found {
        pairs.push((name.to_owned(), value.to_owned()));
    }
}

/// One field of a JSON body, at the type its kind says. The TypeScript sends every
/// flag as a string, and an API that checks types answers 400 to a number in quotes.
/// The kind of a JSON field is the type the capture held, so an int flag goes out as
/// the JSON number its text writes (a decimal too) and a bool flag as `true` or
/// `false`. Text that does not read as its kind goes out as it was. `007` stays a
/// string that way, since JSON has no such number.
fn json_field(param: &CliParam, text: &str) -> Value {
    if !param.has_one_type() {
        let value = param.json_value(text);
        return value.unwrap_or_else(|| Value::String(text.to_owned()));
    }
    let kind = param.kind;
    match kind {
        CliParamKind::Null => Value::Null,
        CliParamKind::String => Value::String(text.to_owned()),
        CliParamKind::Object | CliParamKind::Array => serde_json::from_str(text)
            .ok()
            .filter(if kind == CliParamKind::Object {
                Value::is_object
            } else {
                Value::is_array
            })
            .unwrap_or_else(|| Value::String(text.to_owned())),
        CliParamKind::Bool => match text {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => Value::String(text.to_owned()),
        },
        CliParamKind::Int => match serde_json::from_str::<serde_json::Number>(text) {
            // The JSON reader skips spaces around a number, and a flag with them is text.
            Ok(number) if text.trim() == text => Value::Number(number),
            _ => Value::String(text.to_owned()),
        },
    }
}

/// Err is `missing <flag>`, or the message of the error the TypeScript throws
/// when the base URL does not parse. JSON fields follow their captured types.
pub fn build_cli_request(
    base_url: &str,
    command: &CliCommand,
    inputs: &Record<String>,
) -> Result<BuiltCliRequest, String> {
    let input = |name: &str| inputs.get(name).filter(|value| !value.is_empty());
    let missing = |name: &str| format!("missing {name}");
    let mut path = command.path.clone();
    for name in command.params.keys() {
        let value = input(name).ok_or_else(|| missing(name))?;
        path = path.replace(&format!("{{{name}}}"), &encode_uri_component(value));
    }
    let base_url = command.base_url(base_url);
    let base = if base_url.ends_with('/') {
        base_url.to_owned()
    } else {
        format!("{base_url}/")
    };
    let mut url = Url::parse(&base)
        .and_then(|base| base.join(&path))
        .map_err(|_| "Invalid URL")?;
    let mut pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    let mut query_set = false;
    for (name, param) in &command.query {
        if let Some(value) = input(name) {
            set_pair(&mut pairs, name, value);
            query_set = true;
        } else if param.required {
            return Err(missing(name));
        }
    }
    if query_set {
        url.query_pairs_mut().clear().extend_pairs(&pairs);
    }
    // The fields in `fields` that have a value, or the first required one that has none.
    let filled = |fields: &Record<CliParam>| -> Result<Record<String>, String> {
        let mut payload = Record::new();
        for (name, param) in fields {
            if let Some(value) = input(name) {
                payload.insert(name.clone(), value.clone());
            } else if param.required {
                return Err(missing(name));
            }
        }
        Ok(payload)
    };
    let mut body = None;
    match body_kind(command, inputs)? {
        Some(BodyKind::Json) => {
            let json = json_fields(command).cloned().unwrap_or_default();
            let payload: Record<Value> = js_key_order(filled(&json)?)
                .into_iter()
                .map(|(name, text)| {
                    let value = json_field(&json[&name], &text);
                    (name, value)
                })
                .collect();
            if !payload.is_empty() {
                body = serde_json::to_string(&payload).ok();
            }
        }
        Some(BodyKind::Form) => {
            let payload = filled(&form_fields(command).cloned().unwrap_or_default())?;
            if !payload.is_empty() {
                body = Some(
                    form_urlencoded::Serializer::new(String::new())
                        .extend_pairs(&payload)
                        .finish(),
                );
            }
        }
        None => {}
    }
    // A header flag goes out as the request header of its name. A line break in its
    // value would start a header of its own.
    let mut headers = command.fixed_headers.clone();
    for name in command.headers.keys() {
        if let Some(value) = input(name) {
            if value.chars().any(|c| c.is_control() && c != '\t') {
                return Err(format!("{name} holds a line break or a control character"));
            }
            headers.insert(name.clone(), value.clone());
        }
    }
    if url.path().contains('^') && !url.cannot_be_a_base() {
        url.set_path(&pathname(&url));
    }
    Ok(BuiltCliRequest {
        url: url.into(),
        method: command.method.clone(),
        body: body.filter(|body| !body.is_empty()),
        headers,
    })
}

pub const RAW_PREVIEW_CHARS: usize = 1_500;
pub const EXTRACT_MAX_CHARS: usize = 2_000_000;
pub const EXTRACT_FETCH_TIMEOUT_MS: u64 = 15_000;
pub const EXTRACT_NOTE_NONE: &str = "selector matched nothing";
pub const EXTRACT_NOTE_CAPPED: &str = "page read was capped";
const FIELD_VALUE_MAX: usize = 500;
static FIELD_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| fixed_regex(r"^[A-Za-z][A-Za-z0-9_-]{0,40}$"));
static ATTR_RE: LazyLock<Regex> =
    LazyLock::new(|| fixed_regex(r"^[A-Za-z_:][A-Za-z0-9_:-]{0,40}$"));

/// `raw` is the untyped value as saved or as an agent passed it. Ok(None) when
/// there is no extract.
pub fn parse_extract(raw: &Value) -> Result<Option<CliExtract>, String> {
    let row = match raw {
        Value::Null => return Ok(None),
        Value::Object(row) => row,
        _ => return Err("extract must be an object".to_owned()),
    };
    let selector = row
        .get("selector")
        .and_then(Value::as_str)
        .map(js_trim)
        .filter(|selector| !selector.is_empty())
        .ok_or("extract.selector is required")?;
    if utf16_len(selector) > 400 || has_control(selector) {
        return Err("extract.selector is invalid".to_owned());
    }
    let limit = match row.get("limit") {
        None | Some(Value::Null) => 5,
        Some(limit) => limit
            .as_f64()
            .filter(|limit| limit.fract() == 0.0 && (1.0..=20.0).contains(limit))
            .ok_or("extract.limit must be an integer from 1 to 20")? as u32,
    };
    let rows = row
        .get("fields")
        .and_then(Value::as_array)
        .filter(|rows| (1..=6).contains(&rows.len()))
        .ok_or("extract.fields needs 1 to 6 fields")?;
    let mut fields: Vec<CliExtractField> = Vec::new();
    for field in rows {
        let item = field.as_object().ok_or("extract field must be an object")?;
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| FIELD_NAME_RE.is_match(name))
            .ok_or("extract field name must be a short identifier")?;
        if fields.iter().any(|seen| seen.name == name) {
            return Err(format!("duplicate extract field: {name}"));
        }
        let mut next = CliExtractField {
            name: name.to_owned(),
            selector: None,
            attr: None,
        };
        if let Some(selector) = item.get("selector").filter(|value| !value.is_null()) {
            // The length and control-character checks see the untrimmed text.
            let selector = selector
                .as_str()
                .filter(|text| {
                    !js_trim(text).is_empty() && utf16_len(text) <= 200 && !has_control(text)
                })
                .ok_or_else(|| format!("extract field {name} has a bad selector"))?;
            next.selector = Some(js_trim(selector).to_owned());
        }
        if let Some(attr) = item.get("attr").filter(|value| !value.is_null())
            && attr.as_str() != Some("text")
        {
            let attr = attr
                .as_str()
                .filter(|attr| ATTR_RE.is_match(attr))
                .ok_or_else(|| format!("extract field {name} has a bad attr"))?;
            next.attr = Some(attr.to_owned());
        }
        fields.push(next);
    }
    Ok(Some(CliExtract {
        selector: selector.to_owned(),
        limit,
        fields,
    }))
}

/// Keep a valid extract and drop a broken one. Other command fields stay as saved.
pub fn attach_extract(mut command: CliCommand) -> CliCommand {
    command.extract = command
        .extract
        .take()
        .and_then(|extract| serde_json::to_value(extract).ok())
        .and_then(|raw| parse_extract(&raw).ok().flatten());
    command
}

pub fn scrub_extract_items(
    items: &[Record<String>],
    fields: &[CliExtractField],
) -> Vec<Record<String>> {
    items
        .iter()
        .map(|item| {
            let mut out: Record<String> = Record::new();
            // The named fields come first, in the order the extract lists them. A key
            // written twice keeps its first position.
            let named = fields
                .iter()
                .filter_map(|field| item.get_key_value(&field.name));
            for (key, value) in named.chain(item) {
                let text = if secret_field(key) {
                    "****".to_owned()
                } else {
                    scrub_secrets(value)
                };
                out.insert(key.clone(), utf16_prefix(&text, FIELD_VALUE_MAX).to_owned());
            }
            js_key_order(out)
        })
        .collect()
}

fn looks_like_html(body: &str) -> bool {
    let head = utf16_prefix(body, 300)
        .trim_start_matches(is_js_space)
        .to_lowercase();
    ["<!doctype html", "<html", "<head", "<body"]
        .iter()
        .any(|tag| head.starts_with(tag))
}

/// The part of a run result `run_json_body` reads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CliRunBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_cut: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<Record<String>>>,
}

/// The run body to show in a JSON viewer, or None when it is cut, extracted, or not JSON.
pub fn run_json_body(result: &CliRunBody) -> Option<&str> {
    // An empty item list still means the run extracted.
    if result.items.is_some() || result.body_cut == Some(true) {
        return None;
    }
    let body = non_empty(&result.body)?;
    let trimmed = js_trim(body);
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return None;
    }
    serde_json::from_str::<IgnoredAny>(trimmed)
        .is_ok()
        .then_some(body)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PresentedBody {
    pub body: String,
    pub body_cut: bool,
}

/// HTML pages are previewed. JSON and other short bodies stay whole.
pub fn present_raw_body(body: &str, body_truncated: bool) -> PresentedBody {
    let whole = !looks_like_html(body) || (!body_truncated && utf16_len(body) <= RAW_PREVIEW_CHARS);
    let shown = if whole {
        body
    } else {
        utf16_prefix(body, RAW_PREVIEW_CHARS)
    };
    PresentedBody {
        body: shown.to_owned(),
        body_cut: !whole,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractSpec {
    pub url: String,
    pub method: String,
    pub headers: Record<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    pub extract: CliExtract,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExtractJob<'a> {
    url: &'a str,
    method: &'a str,
    headers: &'a Record<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<&'a str>,
    timeout_ms: u64,
    max_chars: usize,
    selector: &'a str,
    limit: u32,
    fields: &'a [CliExtractField],
    note_none: &'a str,
    note_capped: &'a str,
}

const EXTRACT_SCRIPT_HEAD: &str = "\n(async () => {\n  const job = ";
const EXTRACT_SCRIPT_TAIL: &str = r#"
  const ac = new AbortController()
  const timer = setTimeout(() => ac.abort(), job.timeoutMs)
  try {
    const init = {
      method: job.method,
      headers: job.headers,
      credentials: 'include',
      redirect: 'follow',
      cache: 'no-store',
      signal: ac.signal
    }
    if (job.body != null && job.method !== 'GET' && job.method !== 'HEAD') init.body = job.body
    const res = await fetch(job.url, init)
    clearTimeout(timer)
    const buf = await res.arrayBuffer()
    const bytes = new Uint8Array(buf)
    const total = bytes.length
    const slice = total > job.maxChars ? bytes.slice(0, job.maxChars) : bytes
    const ctm = /charset\s*=\s*["']?([^;"'\s]+)/i.exec(res.headers.get('content-type') || '')
    let html
    try {
      html = new TextDecoder(ctm ? ctm[1].toLowerCase() : 'utf-8', { fatal: false }).decode(slice)
    } catch (_e) {
      html = new TextDecoder('utf-8', { fatal: false }).decode(slice)
    }
    if (html.charCodeAt(0) === 0xfeff) html = html.slice(1)
    const doc = new DOMParser().parseFromString(html, 'text/html')
    let nodes
    try {
      nodes = Array.from(doc.querySelectorAll(job.selector))
    } catch (_e) {
      return { status: res.status, error: 'invalid selector', items: [], matched: 0 }
    }
    const items = []
    for (const node of nodes.slice(0, job.limit)) {
      const item = {}
      for (const field of job.fields) {
        let el = node
        if (field.selector) {
          try { el = node.querySelector(field.selector) } catch (_e) { el = null }
        }
        let value = ''
        if (el) {
          if (field.attr && field.attr !== 'text') value = el.getAttribute(field.attr) || ''
          else value = el.textContent || ''
        }
        value = value.replace(/\s+/g, ' ').trim()
        if (value.length > 500) value = value.slice(0, 500)
        if ((field.attr === 'href' || field.attr === 'src') && value) {
          try { value = new URL(value, res.url).href } catch (_e) {}
        }
        item[field.name] = value
      }
      items.push(item)
    }
    const truncated = total > job.maxChars
    let note
    if (nodes.length === 0) note = truncated ? job.noteNone + '; ' + job.noteCapped : job.noteNone
    else if (truncated) note = job.noteCapped
    return { status: res.status, matched: nodes.length, items, note }
  } catch (e) {
    clearTimeout(timer)
    const isAbort = e && e.name === 'AbortError'
    return {
      status: 0,
      items: [],
      matched: 0,
      error: isAbort
        ? 'fetch aborted after ' + job.timeoutMs + 'ms with no response'
        : ((e && e.message) ? e.message : String(e))
    }
  }
})()
"#;

/// In-page fetch plus DOMParser. Selector text is JSON, never spliced into the script.
pub fn build_extract_expression(spec: &ExtractSpec) -> String {
    let has_body = spec.method != "GET" && spec.method != "HEAD";
    let job = ExtractJob {
        url: &spec.url,
        method: &spec.method,
        headers: &spec.headers,
        body: spec.body.as_deref().filter(|_| has_body),
        timeout_ms: EXTRACT_FETCH_TIMEOUT_MS,
        max_chars: EXTRACT_MAX_CHARS,
        selector: &spec.extract.selector,
        limit: spec.extract.limit,
        fields: &spec.extract.fields,
        note_none: EXTRACT_NOTE_NONE,
        note_capped: EXTRACT_NOTE_CAPPED,
    };
    let job = serde_json::to_string(&job).unwrap_or_default();
    format!("{EXTRACT_SCRIPT_HEAD}{job}{EXTRACT_SCRIPT_TAIL}")
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use proptest::prelude::*;
    use rstest::rstest;
    use serde_json::json;

    use super::*;

    const UUID: &str = "550e8400-e29b-41d4-a716-446655440000";
    const UUID_2: &str = "550e8400-e29b-41d4-a716-446655440001";

    fn call(request_id: &str, url: &str) -> CapturedCall {
        CapturedCall {
            request_id: request_id.to_owned(),
            method: "GET".to_owned(),
            url: url.to_owned(),
            ..CapturedCall::default()
        }
    }

    fn post(request_id: &str, url: &str, body: &str) -> CapturedCall {
        CapturedCall {
            method: "POST".to_owned(),
            request_post_data: Some(body.to_owned()),
            ..call(request_id, url)
        }
    }

    fn compile(calls: &[CapturedCall]) -> CliData {
        compile_cli(calls, &CompileOptions::default()).expect("compiles")
    }

    fn record<V, const N: usize>(pairs: [(&str, V); N]) -> Record<V> {
        pairs
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect()
    }

    fn strings<const N: usize>(pairs: [(&str, &str); N]) -> Record<String> {
        record(pairs.map(|(key, value)| (key, value.to_owned())))
    }

    fn param(kind: CliParamKind, required: bool) -> CliParam {
        CliParam::new(kind, required)
    }

    fn optional(kind: CliParamKind) -> CliParam {
        param(kind, false)
    }

    fn field(name: &str, selector: Option<&str>, attr: Option<&str>) -> CliExtractField {
        CliExtractField {
            name: name.to_owned(),
            selector: selector.map(str::to_owned),
            attr: attr.map(str::to_owned),
        }
    }

    fn command(name: &str, method: &str, path: &str) -> CliCommand {
        CliCommand {
            fixed_headers: Default::default(),
            name: name.to_owned(),
            desc: "d".to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
            origin: None,
            effect: if method == "GET" {
                CliEffect::Read
            } else {
                CliEffect::Write
            },
            evidence_request_ids: vec!["r1".to_owned()],
            params: Record::new(),
            query: Record::new(),
            body: None,
            session_headers: Vec::new(),
            response_pointers: Vec::new(),
            headers: Record::new(),
            extract: None,
            kind: CallKind::Call,
            messages: None,
            also_called: false,
            multipart: false,
            upload_fields: Record::new(),
            body_types: BTreeMap::new(),
        }
    }

    fn keys<V>(map: &Record<V>) -> Vec<&str> {
        map.keys().map(String::as_str).collect()
    }

    fn paths(data: &CliData) -> Vec<&str> {
        data.commands.iter().map(|c| c.path.as_str()).collect()
    }

    fn names(data: &CliData) -> Vec<&str> {
        data.commands.iter().map(|c| c.name.as_str()).collect()
    }

    /// The four-command CLI the describe, curl and request tests share.
    fn shop() -> CliData {
        let orders = CliCommand {
            evidence_request_ids: vec!["a".to_owned(), "b".to_owned()],
            params: record([("id0", param(CliParamKind::String, true))]),
            query: record([
                ("page", param(CliParamKind::Int, true)),
                ("a b", optional(CliParamKind::String)),
            ]),
            session_headers: vec!["x-csrf-token".to_owned(), "x-xsrf".to_owned()],
            ..command("get-orders-id0", "GET", "/orders/{id0}")
        };
        let items = CliCommand {
            evidence_request_ids: vec!["c".to_owned()],
            body: Some(CliBody {
                json: Some(record([
                    ("title", optional(CliParamKind::String)),
                    ("n", param(CliParamKind::Int, true)),
                ])),
                form: None,
            }),
            ..command("post-items", "POST", "/items")
        };
        let login = CliCommand {
            evidence_request_ids: vec!["d".to_owned()],
            body: Some(CliBody {
                json: None,
                form: Some(record([
                    ("user name", optional(CliParamKind::String)),
                    ("ok", optional(CliParamKind::Bool)),
                ])),
            }),
            ..command("post-login", "POST", "/login")
        };
        let search = CliCommand {
            evidence_request_ids: vec!["e".to_owned()],
            extract: Some(CliExtract {
                selector: "li.row".to_owned(),
                limit: 3,
                fields: vec![
                    field("title", Some("h2"), None),
                    field("link", Some("a"), Some("href")),
                ],
            }),
            ..command("get-search", "GET", "/search")
        };
        CliData {
            site: "shop".to_owned(),
            title: "Shop".to_owned(),
            base_url: "https://shop.example".to_owned(),
            commands: vec![orders, items, login, search],
            writes: true,
        }
    }

    // ── cli-spec.test.ts ────────────────────────────────────────────────────

    #[test]
    fn two_calls_on_same_uuid_path_merge_into_one_command_with_id0_path() {
        let data = compile(&[
            CapturedCall {
                status: Some(200),
                ..call("a", &format!("https://shop.example/api/orders/{UUID}"))
            },
            CapturedCall {
                status: Some(200),
                ..call("b", &format!("https://shop.example/api/orders/{UUID_2}"))
            },
        ]);
        assert_eq!(data.commands.len(), 1);
        assert_eq!(data.commands[0].path, "/api/orders/{id0}");
        assert_eq!(data.commands[0].evidence_request_ids, ["a", "b"]);
        assert!(!data.writes);
    }

    #[test]
    fn js_and_woff2_do_not_become_commands() {
        let typed = |id: &str, url: &str, resource_type: &str| CapturedCall {
            resource_type: Some(resource_type.to_owned()),
            ..call(id, url)
        };
        let data = compile(&[
            typed("js", "https://shop.example/assets/app.js", "Script"),
            typed("font", "https://shop.example/font.woff2", "Font"),
            CapturedCall {
                status: Some(200),
                ..typed("api", "https://shop.example/api/health", "XHR")
            },
        ]);
        assert_eq!(paths(&data), ["/api/health"]);
    }

    #[test]
    fn q_and_json_title_become_flags_and_secret_body_fields_keep_their_name_without_a_value() {
        let data = compile(&[CapturedCall {
            resource_type: Some("Fetch".to_owned()),
            status: Some(201),
            mime_type: Some("application/json".to_owned()),
            request_headers: Some(strings([
                ("authorization", "Bearer secret-value"),
                ("x-csrf-token", "secret-value"),
            ])),
            response_body: Some(r#"{"ok":true}"#.to_owned()),
            ..post(
                "post",
                "https://shop.example/api/items?q=hat",
                r#"{"title":"Hat","csrf_token":"secret-value","authorization":"secret-value","pass":"hunter2"}"#,
            )
        }]);
        let command = &data.commands[0];
        let flag = Some(&optional(CliParamKind::String));
        assert_eq!(command.query.get("q"), flag);
        let json = json_fields(command).expect("json body");
        assert_eq!(json.get("title"), flag);
        assert_eq!(json.get("pass"), flag);
        // The names stay, or a client could not send the call. The values never do.
        assert_eq!(json.get("csrf_token"), flag);
        assert_eq!(json.get("authorization"), flag);
        assert_eq!(command.session_headers, ["x-csrf-token"]);
        let exported = export_curl(&data);
        assert!(exported.contains("$flag_title"));
        assert!(exported.contains("$flag_pass"));
        assert!(exported.contains("$flag_csrf_token"));
        assert!(!exported.contains("hunter2"));
        assert!(!exported.contains("secret-value"));
        assert!(!exported.contains("Cookie"));
        let saved = serde_json::to_string(&data).expect("serializes");
        assert!(!saved.contains("hunter2"));
        assert!(!saved.contains("secret-value"));
    }

    #[test]
    fn a_login_body_keeps_its_password_as_a_flag_that_no_capture_fills() {
        let body = r#"{"email":"ada@example.test","password":"hunter2"}"#;
        let data = compile(&[post("post", "https://shop.example/api/login", body)]);
        let command = &data.commands[0];
        // Without the field a client cannot sign in, so its name stays a flag.
        assert_eq!(
            json_fields(command).expect("json body").get("password"),
            Some(&optional(CliParamKind::String))
        );
        let filled = captured_flag_values(
            command,
            &[CapturedFlagSource {
                url: "https://shop.example/api/login".to_owned(),
                request_post_data: Some(body.to_owned()),
                request_headers: None,
            }],
        );
        assert_eq!(
            filled
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect::<Vec<_>>(),
            [("email", "ada@example.test")]
        );
        assert!(
            !serde_json::to_string(&data)
                .expect("serializes")
                .contains("hunter2")
        );
    }

    /// The names of the header flags of `command`.
    fn headers(command: &CliCommand) -> Vec<&str> {
        command.headers.keys().map(String::as_str).collect()
    }

    #[test]
    fn a_header_the_site_asks_for_becomes_a_flag_that_no_capture_fills() {
        let data = compile(&[CapturedCall {
            resource_type: Some("Fetch".to_owned()),
            status: Some(201),
            request_headers: Some(strings([
                ("Idempotency-Key", "k-1"),
                ("X-Tenant", "acme"),
                ("X-Requested-With", "XMLHttpRequest"),
                ("Accept", "application/json"),
                ("X-Api-Key", "SECRET-KEY"),
                ("X-Csrf-Token", "t1"),
            ])),
            ..post(
                "post",
                "https://shop.example/api/checkout",
                r#"{"email":"a@b.test"}"#,
            )
        }]);
        let command = &data.commands[0];
        // The library's XHR mark is sent on its own, so it is no flag.
        assert_eq!(
            (headers(command), command_flag_names(command)),
            (
                vec!["idempotency-key", "x-tenant"],
                vec!["idempotency-key", "x-tenant", "email"]
            )
        );
        assert!(command.headers.values().all(|param| !param.required));
        let filled = captured_flag_values(
            command,
            &[CapturedFlagSource {
                url: "https://shop.example/api/checkout".to_owned(),
                request_post_data: Some(r#"{"email":"a@b.test"}"#.to_owned()),
                request_headers: Some(strings([
                    ("Idempotency-Key", "k-1"),
                    ("X-Tenant", "acme"),
                    ("X-Requested-With", "XMLHttpRequest"),
                ])),
            }],
        );
        assert_eq!(filled, strings([("email", "a@b.test")]));
        let saved = serde_json::to_string(&data).expect("serializes");
        for value in ["k-1", "SECRET-KEY", "acme"] {
            assert!(!saved.contains(value), "{value} reached the spec");
        }
    }

    #[test]
    fn the_xhr_mark_goes_out_by_default_and_any_other_value_stays_a_flag() {
        let fetch = |id: &str, value: Option<&str>| CapturedCall {
            resource_type: Some("Fetch".to_owned()),
            status: Some(200),
            request_headers: value.map(|value| strings([("X-Requested-With", value)])),
            ..call(id, &format!("https://shop.example/api/{id}"))
        };
        let data = compile(&[
            fetch("mark", Some(" xmlhttprequest")),
            fetch("other", Some("com.example.app")),
            fetch("none", None),
        ]);
        let command = |id: &str| {
            data.commands
                .iter()
                .find(|command| command.path == format!("/api/{id}"))
                .expect("a command")
        };
        let fixed = strings([(REQUESTED_WITH, XHR)]);
        assert_eq!(command("mark").fixed_headers, fixed);
        assert!(headers(command("mark")).is_empty());
        assert!(command("other").fixed_headers.is_empty());
        assert_eq!(headers(command("other")), [REQUESTED_WITH]);
        assert!(command("none").fixed_headers.is_empty() && command("none").headers.is_empty());
        let sent = |id: &str| {
            build_cli_request("https://shop.example", command(id), &Record::new())
                .expect("builds")
                .headers
        };
        assert_eq!(sent("mark"), fixed);
        assert!(sent("other").is_empty() && sent("none").is_empty());
        let curl = export_curl(&data);
        assert!(
            curl.contains(" -H 'x-requested-with: XMLHttpRequest'"),
            "{curl}"
        );
        assert!(
            curl.contains(r#" -H 'x-requested-with: '"$flag_x_requested_with""#),
            "{curl}"
        );
        assert!(
            !serde_json::to_string(&data)
                .expect("saved")
                .contains("com.example.app")
        );
        // A saved file keeps the mark and nothing else as a fixed header.
        let mut saved = serde_json::to_value(command("mark")).expect("saved");
        saved["fixedHeaders"] = json!({ "cookie": "sid=1", "X-Requested-With": "XMLHttpRequest" });
        let loaded: CliCommand = serde_json::from_value(saved.clone()).expect("loads");
        assert_eq!(loaded.fixed_headers, fixed);
        saved["fixedHeaders"] = json!({ "x-requested-with": "other" });
        let loaded: CliCommand = serde_json::from_value(saved).expect("loads");
        assert!(loaded.fixed_headers.is_empty());
    }

    #[test]
    fn a_csrf_header_with_an_underscore_is_a_session_header_too() {
        let data = compile(&[CapturedCall {
            request_headers: Some(strings([
                ("csrf_token", "t1"),
                ("X_XSRF_TOKEN", "t2"),
                ("X-CSRF-Token", "t3"),
                ("csrf`id`", "t4"),
            ])),
            ..post("post", "https://shop.example/api/items", "{}")
        }]);
        assert_eq!(
            data.commands[0].session_headers,
            ["csrf_token", "x-csrf-token", "x_xsrf_token"]
        );
    }

    #[test]
    fn a_compile_past_its_limit_names_the_requests_of_each_command_it_left_out() {
        let mut calls: Vec<CapturedCall> = (0..23)
            .map(|n| call(&format!("r{n}"), &format!("https://shop.example/row{n}")))
            .collect();
        calls.push(call("again", "https://shop.example/row21?page=2"));
        let (data, left_out) =
            compile_counted(&calls, &CompileOptions::default()).expect("compiles");
        assert_eq!(data.commands.len(), DEFAULT_COMMANDS);
        assert_eq!(left_out, [vec!["r20"], vec!["r21", "again"], vec!["r22"]]);
        let (_, none) =
            compile_counted(&calls[..20], &CompileOptions::default()).expect("compiles");
        assert!(none.is_empty());
    }

    #[test]
    fn a_command_without_a_header_flag_writes_none() {
        let data = compile(&[post("post", "https://shop.example/api/items", "{}")]);
        assert!(data.commands[0].headers.is_empty());
        assert!(
            !serde_json::to_string(&data.commands[0])
                .expect("serializes")
                .contains("headers")
        );
    }

    #[test]
    fn a_form_in_plain_text_or_in_parts_gives_away_nothing_that_was_typed() {
        let form = |content_type: &str, body: &str| {
            let data = compile(&[CapturedCall {
                kind: CallKind::Form,
                request_headers: Some(strings([("Content-Type", content_type)])),
                ..post("1", "https://shop.example/desk", body)
            }]);
            let saved = serde_json::to_string(&data).expect("serializes");
            assert!(!saved.contains("harbor"), "{saved}");
            assert!(data.commands[0].body.is_none());
            (data.commands[0].multipart, export_curl(&data))
        };
        let (parts, _) = form("text/plain", "note=a\r\nharbor=b\r\n");
        assert!(!parts);
        let (parts, script) = form(
            "multipart/form-data; boundary=x",
            "--x\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nharbor=1\r\n--x--",
        );
        assert!(parts);
        assert!(script.contains("Add each field with -F"), "{script}");
    }

    /// What a saved command says of a POST of `body` with `content_type`: its fields, the
    /// media types of its body and the names of its upload.
    fn saved_body(calls: &[(Option<&str>, &str)]) -> [Value; 3] {
        let calls: Vec<CapturedCall> = calls
            .iter()
            .enumerate()
            .map(|(at, (content_type, body))| CapturedCall {
                request_headers: content_type.map(|value| strings([("Content-Type", value)])),
                ..post(&at.to_string(), "https://shop.example/api/items", body)
            })
            .collect();
        let saved = serde_json::to_value(&compile(&calls).commands[0]).expect("serializes");
        assert!(!saved.to_string().contains("harbor"), "{saved}");
        ["body", "bodyTypes", "uploadFields"].map(|key| saved[key].clone())
    }

    #[rstest]
    #[case::text(Some("Text/Plain;charset=UTF-8"), "harbor", json!({ "text/plain": [] }))]
    #[case::number_as_text(Some("text/plain"), "12", json!({ "text/plain": [] }))]
    #[case::list(Some("application/json"), r#"[{"harbor":1}]"#, json!({ "application/json": ["array"] }))]
    #[case::list_as_text(Some("text/plain"), "[1]", json!({ "text/plain": ["array"] }))]
    #[case::list_without_a_type(None, "[1]", json!({ "application/json": ["array"] }))]
    #[case::one_value(Some("application/json"), r#""harbor=1""#, json!({ "application/json": ["string"] }))]
    #[case::no_field(Some("application/json"), "{}", json!({ "application/json": ["object"] }))]
    #[case::file(Some("application/octet-stream"), "harbor=1", json!({ "application/octet-stream": [] }))]
    #[case::xml(Some("application/xml"), r#"<harbor id="1"/>"#, json!({ "application/xml": [] }))]
    #[case::bytes_without_a_type(None, "harbor", json!({ "application/octet-stream": [] }))]
    #[case::no_media_type(Some("x'; harbor"), "[1]", json!({ "application/json": ["array"] }))]
    fn a_body_that_is_no_set_of_fields_keeps_its_media_type(
        #[case] content_type: Option<&str>,
        #[case] body: &str,
        #[case] expected: Value,
    ) {
        assert_eq!(
            saved_body(&[(content_type, body)]),
            [Value::Null, expected, Value::Null]
        );
    }

    #[test]
    fn json_fields_keep_the_media_type_they_were_sent_as() {
        let types = |calls: &[(Option<&str>, &str)]| {
            let [body, types, _] = saved_body(calls);
            assert_eq!(body["json"]["a"]["kind"], "int");
            types
        };
        let fields = r#"{"a":1}"#;
        let usual = (Some("application/json; charset=utf-8"), fields);
        let other = (Some("application/vnd.api+json"), fields);
        assert_eq!(
            types(&[other]),
            json!({ "application/vnd.api+json": ["object"] })
        );
        assert_eq!(
            types(&[other, usual, (Some("text/plain"), "[1]")]),
            json!({
                "application/json": ["object"], "application/vnd.api+json": ["object"],
                "text/plain": ["array"]
            })
        );
        // Nothing new is said of the body that nearly every site sends.
        assert_eq!(types(&[usual, (None, fields)]), Value::Null);
        assert_eq!(saved_body(&[(None, "a=1")])[1], Value::Null);
    }

    #[test]
    fn an_upload_keeps_the_names_of_its_fields_and_nothing_of_what_was_sent() {
        let form = Some("multipart/form-data; boundary=x");
        let part = |head: &str, content: &str| {
            format!("--x\r\nContent-Disposition: form-data; {head}\r\n\r\n{content}\r\n")
        };
        let fake = "harbor\r\n\r\ncontent-disposition: form-data; name=\"harbor\"";
        let sent = [
            part("name=\"title\"", fake),
            part(
                "name=\"file\"; filename=\"harbor.png\"\r\nContent-Type: image/png",
                "harbor",
            ),
            part("name=\"\"", "harbor"),
            part("filename=\"harbor\"", "harbor"),
            "--x--\r\n".to_owned(),
        ]
        .concat();
        assert_eq!(
            saved_body(&[(form, &sent)]),
            [
                Value::Null,
                Value::Null,
                json!({ "title": false, "file": true })
            ]
        );
        // The capture does not have every upload.
        assert_eq!(
            saved_body(&[(form, "")]),
            [Value::Null, Value::Null, Value::Null]
        );
    }

    #[test]
    fn a_saved_media_type_that_is_none_does_not_load() {
        let mut saved = serde_json::to_value(command("a", "POST", "/a")).expect("serializes");
        saved["bodyTypes"] = json!({ "text/plain": ["array"], "a/b' $(id)": [], "a\nb: c": [] });
        let read: CliCommand = serde_json::from_value(saved).expect("reads");
        let read = serde_json::to_value(read).expect("serializes");
        assert_eq!(read["bodyTypes"], json!({ "text/plain": ["array"] }));
    }

    #[test]
    fn a_curl_script_sends_and_names_what_the_pages_sent() {
        let script = |calls: &[(&str, &str)]| {
            let calls: Vec<CapturedCall> = calls
                .iter()
                .map(|(content_type, body)| CapturedCall {
                    request_headers: Some(strings([("Content-Type", content_type)])),
                    ..post("1", "https://shop.example/api/items", body)
                })
                .collect();
            export_curl(&compile(&calls))
        };
        let other = script(&[("application/vnd.api+json", r#"{"a":1}"#)]);
        assert!(
            other.contains("-H 'content-type: application/vnd.api+json' --data"),
            "{other}"
        );
        assert!(!other.contains("--data-binary"), "{other}");
        let list = script(&[("text/plain", "[1]"), ("application/json", r#"{"a":1}"#)]);
        assert!(
            list.contains("-H 'content-type: application/json' --data"),
            "{list}"
        );
        assert!(
            list.contains(
                "without named fields. Add it with -H 'content-type: text/plain' --data-binary."
            ),
            "{list}"
        );
    }

    #[test]
    fn a_curl_line_with_a_body_does_not_ask_for_the_fields_of_a_form_too() {
        let sent = |id: &str, content_type: &str, body: &str| CapturedCall {
            request_headers: Some(strings([("Content-Type", content_type)])),
            ..post(id, "https://shop.example/api/items", body)
        };
        let script = export_curl(&compile(&[
            sent("1", "application/json", r#"{"title":"Hat"}"#),
            sent("2", "multipart/form-data; boundary=x", "--x--"),
        ]));
        assert!(script.contains("--data"), "{script}");
        assert!(!script.contains("Add each field with -F"), "{script}");
        assert!(script.contains("-F in place of --data"), "{script}");
    }

    #[test]
    fn a_header_name_with_a_quote_a_line_break_or_a_shell_word_is_no_flag() {
        let data = compile(&[CapturedCall {
            resource_type: Some("Fetch".to_owned()),
            status: Some(201),
            request_headers: Some(strings([
                ("X-Tenant", "acme"),
                ("x-a'b", "1"),
                ("x-a\nb", "1"),
                ("x-$(id)", "1"),
                ("x-`id`", "1"),
            ])),
            ..post(
                "post",
                "https://shop.example/api/checkout",
                r#"{"email":"a@b.test"}"#,
            )
        }]);
        assert_eq!(headers(&data.commands[0]), vec!["x-tenant"]);
        let script = export_curl(&data);
        for word in ["x-a'b", "x-a\nb", "$(id)", "`id`"] {
            assert!(!script.contains(word), "{word} reached:\n{script}");
        }
    }

    #[test]
    fn a_header_flag_value_goes_out_as_it_is_and_a_line_break_is_refused() {
        let command = CliCommand {
            headers: record([("x-tenant", optional(CliParamKind::String))]),
            ..command("post-checkout", "POST", "/api/checkout")
        };
        let built = build_cli_request(
            "https://shop.example",
            &command,
            &strings([("x-tenant", "a'b $(id) `id`")]),
        )
        .expect("builds");
        assert_eq!(built.headers, strings([("x-tenant", "a'b $(id) `id`")]));
        for value in ["a\nb", "a\rb", "a\u{0}b"] {
            assert_eq!(
                build_cli_request(
                    "https://shop.example",
                    &command,
                    &strings([("x-tenant", value)]),
                ),
                Err("x-tenant holds a line break or a control character".to_owned()),
                "{value:?}"
            );
        }
    }

    #[test]
    fn curl_quotes_a_field_name_and_a_path_that_hold_shell_characters() {
        let command = CliCommand {
            body: Some(CliBody {
                json: Some(record([("a'b $(id)", optional(CliParamKind::String))])),
                form: None,
            }),
            ..command("post-items", "POST", "/api/$(id)/`id`/\"x\"")
        };
        let data = CliData {
            commands: vec![command],
            ..shop()
        };
        let script = export_curl(&data);
        assert!(
            script.contains(r#""$BASE/api/\$(id)/\`id\`/\"x\"""#),
            "{script}"
        );
        assert!(
            script.contains(r#"--data '{"a'\''b $(id)":"'"$flag_a_b___id_"'"}'"#),
            "{script}"
        );
    }

    #[test]
    fn curl_puts_a_query_name_in_a_shell_variable_of_its_own() {
        let command = CliCommand {
            query: record([
                ("a$(id)`id`", optional(CliParamKind::String)),
                ("page-size", optional(CliParamKind::Int)),
            ]),
            ..command("get-items", "GET", "/api/items")
        };
        let data = CliData {
            commands: vec![command],
            ..shop()
        };
        let script = export_curl(&data);
        assert!(
            script.contains(
                r#""$BASE/api/items?a%24(id)%60id%60=$(url_encode "$flag_a__id__id_")&page-size=$(url_encode "$flag_page_size")""#
            ),
            "{script}"
        );
    }

    #[test]
    fn a_method_that_is_no_http_method_is_neither_compiled_nor_exported() {
        let calls = [
            CapturedCall {
                method: "GET;id".to_owned(),
                ..call("1", "https://shop.example/api/items")
            },
            call("2", "https://shop.example/api/other"),
        ];
        let data = compile_cli(&calls, &CompileOptions::default()).expect("compiles");
        let methods: Vec<&str> = data.commands.iter().map(|c| c.method.as_str()).collect();
        assert_eq!(methods, ["GET"]);

        let data = CliData {
            commands: vec![
                command("post-x", "POST;id", "/api/x"),
                command("get-y", "GET", "/api/y"),
            ],
            ..shop()
        };
        let script = export_curl(&data);
        assert!(!script.contains(";id"), "{script}");
        assert!(script.contains(r#"-X GET "$BASE/api/y""#), "{script}");
    }

    #[test]
    fn curl_names_a_path_flag_by_a_shell_variable_and_runs_nothing_of_its_name() {
        let data = CliData {
            commands: vec![
                command("get-a", "GET", "/a/{(touch pwned-paren)}/x"),
                command("get-b", "GET", "/b/{`touch pwned-tick`}"),
                command("get-c", "GET", "/c/{a;touch pwned-semi}"),
                command("get-d", "GET", "/d/{(id)}"),
                command("get-e", "GET", "/e/{id}x/{id0}"),
            ],
            ..shop()
        };
        let script = export_curl(&data);
        for url in [
            r#""$BASE/a/$(url_encode "$flag__touch_pwned_paren_")/x""#,
            r#""$BASE/b/$(url_encode "$flag__touch_pwned_tick_")""#,
            r#""$BASE/c/$(url_encode "$flag_a_touch_pwned_semi")""#,
            r#""$BASE/d/$(url_encode "$flag__id_")""#,
            r#""$BASE/e/$(url_encode "$flag_id")x/$(url_encode "$flag_id0")""#,
        ] {
            assert!(script.contains(url), "{url} is missing in:\n{script}");
        }

        let dir = std::env::temp_dir().join(format!("rever-cli-spec-curl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("makes the folder");
        std::fs::write(dir.join("api.curl.sh"), &script).expect("writes");
        // A `curl` of the shell's own stands in for the real one: nothing is sent.
        let ran = std::process::Command::new("sh")
            .args(["-c", "curl() { :; }; . ./api.curl.sh"])
            .current_dir(&dir)
            .status()
            .expect("sh runs");
        let made: Vec<String> = std::fs::read_dir(&dir)
            .expect("reads the folder")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(ran.success(), "{script}");
        assert_eq!(made, ["api.curl.sh"], "{script}");
    }

    #[test]
    fn a_flag_variable_is_never_one_the_shell_or_the_script_sets() {
        let names = ["-", "_", "1", "PATH", "HOME", "IFS", "BASE"];
        let command = CliCommand {
            query: record(names.map(|name| (name, optional(CliParamKind::String)))),
            ..command("get-items", "GET", "/api/items")
        };
        let data = CliData {
            commands: vec![command],
            ..shop()
        };
        let script = export_curl(&data);
        let query = [
            ("-", "flag_2d"),
            ("_", "flag_5f"),
            ("1", "flag_1"),
            ("PATH", "flag_PATH"),
            ("HOME", "flag_HOME"),
            ("IFS", "flag_IFS"),
            ("BASE", "flag_BASE"),
        ]
        .map(|(name, variable)| format!("{name}=$(url_encode \"${variable}\")"))
        .join("&");
        let url = format!("\"$BASE/api/items?{query}\"");
        assert!(script.contains(&url), "{url} is missing in:\n{script}");

        let dir = std::env::temp_dir().join(format!("rever-cli-spec-vars-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("makes the folder");
        std::fs::write(dir.join("api.curl.sh"), &script).expect("writes");
        // `curl` writes its arguments down instead of sending them, and the command
        // before the script leaves a last argument in `$_`.
        let ran = std::process::Command::new("sh")
            .args([
                "-c",
                r#"curl() { printf '%s\n' "$@" > args; }; BASE=https://shop.example; : left-behind; . ./api.curl.sh"#,
            ])
            .env("HOME", "/home/someone")
            .current_dir(&dir)
            .status()
            .expect("sh runs");
        let args = std::fs::read_to_string(dir.join("args")).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(ran.success(), "{script}");
        assert!(
            args.lines().any(
                |line| line == "https://shop.example/api/items?-=&_=&1=&PATH=&HOME=&IFS=&BASE="
            ),
            "{args}"
        );
    }

    /// [`curl_arguments_in`] of `sh`, which every machine has.
    fn curl_arguments(script: &str, variables: &[(&str, &str)]) -> (Vec<String>, Vec<String>) {
        curl_arguments_in("sh", script, variables).expect("sh runs")
    }

    /// What `shell` hands to `curl` for `script` with `variables` set, an argument per line,
    /// and the names of the files in the folder it ran in. `None` when the machine has no
    /// such shell.
    fn curl_arguments_in(
        shell: &str,
        script: &str,
        variables: &[(&str, &str)],
    ) -> Option<(Vec<String>, Vec<String>)> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rever-cli-spec-sent-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("makes the folder");
        std::fs::write(dir.join("api.curl.sh"), script).expect("writes");
        // A `curl` of the shell's own stands in for the real one: nothing is sent.
        let ran = std::process::Command::new(shell)
            .args(["-c", r#"curl() { printf '%s\n' "$@"; }; . ./api.curl.sh"#])
            .env("BASE", "https://shop.example")
            .envs(variables.iter().copied())
            .current_dir(&dir)
            .output();
        let files = std::fs::read_dir(&dir)
            .expect("reads the folder")
            .map(|entry| entry.expect("an entry").file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        let _ = std::fs::remove_dir_all(&dir);
        let ran = ran.ok()?;
        assert!(ran.status.success(), "{shell}: {script}");
        let sent = String::from_utf8(ran.stdout).expect("text");
        Some((sent.lines().map(str::to_owned).collect(), files))
    }

    #[test]
    #[cfg_attr(windows, ignore = "bash is the starter of WSL on Windows")]
    fn a_path_or_query_value_is_encoded_by_the_line_in_every_shell() {
        let command = CliCommand {
            params: record([("id0", param(CliParamKind::String, true))]),
            query: record([
                ("q", optional(CliParamKind::String)),
                ("empty", optional(CliParamKind::String)),
            ]),
            ..command("get-item", "GET", "/items/{id0}.json")
        };
        let script = export_curl(&CliData {
            commands: vec![command],
            ..shop()
        });
        let variables = [
            ("flag_id0", "a b/c?d#1"),
            (
                "flag_q",
                "x & y=z+100% it's \"q\" $(touch x) `touch y` \\ [1] {2} -_.~ \u{e9}",
            ),
        ];
        let url = "https://shop.example/items/a%20b%2Fc%3Fd%231.json?q=x%20%26%20y%3Dz%2B100%25%20it%27s%20%22q%22%20%24%28touch%20x%29%20%60touch%20y%60%20%5C%20%5B1%5D%20%7B2%7D%20-_.~%20%C3%A9&empty=";
        let mut ran = 0;
        for shell in ["sh", "bash", "zsh", "dash"] {
            let Some((sent, files)) = curl_arguments_in(shell, &script, &variables) else {
                continue;
            };
            ran += 1;
            assert!(
                sent.iter().any(|sent| sent == url),
                "{shell}: {sent:#?}\n{script}"
            );
            assert_eq!(files, ["api.curl.sh"], "{shell}");
        }
        assert!(ran > 0);
    }

    /// An interactive `bash` or `zsh` puts an earlier command in place of a `!` that stands
    /// in double quotes, or refuses the line.
    #[test]
    fn a_mark_that_recalls_a_command_is_encoded_in_the_url() {
        let command = CliCommand {
            query: record([("a!b", optional(CliParamKind::String))]),
            ..command("get-batch", "GET", "/api/items!batch/{id0}!x")
        };
        let script = export_curl(&CliData {
            commands: vec![command],
            ..shop()
        });
        let line = script.lines().find(|line| line.contains("curl -sS"));
        assert!(!line.expect("a curl line").contains('!'), "{script}");
        let (sent, _) = curl_arguments(&script, &[("flag_id0", "7"), ("flag_a_b", "1!")]);
        let url = "https://shop.example/api/items%21batch/7%21x?a%21b=1%21";
        assert!(sent.iter().any(|sent| sent == url), "{sent:?}");
    }

    #[test]
    #[cfg_attr(windows, ignore = "bash is the starter of WSL on Windows")]
    fn a_line_with_a_value_in_its_url_runs_in_a_strict_shell() {
        let command = CliCommand {
            params: record([("id0", param(CliParamKind::String, true))]),
            ..command("get-item", "GET", "/items/{id0}")
        };
        let script = export_curl(&CliData {
            commands: vec![command],
            ..shop()
        });
        let script = format!("set -euo pipefail\nUA=test\n{script}");
        for shell in ["bash", "zsh"] {
            let variables = [("flag_id0", "7")];
            if let Some((sent, _)) = curl_arguments_in(shell, &script, &variables) {
                let url = "https://shop.example/items/7";
                assert!(sent.iter().any(|sent| sent == url), "{shell}: {sent:?}");
            }
        }
    }

    #[test]
    fn a_line_run_without_the_encoding_sends_nothing() {
        let command = CliCommand {
            params: record([("id0", param(CliParamKind::String, true))]),
            ..command("delete-item", "DELETE", "/items/{id0}")
        };
        let script = export_curl(&CliData {
            commands: vec![command],
            ..shop()
        });
        let line = script.lines().find(|line| line.contains("curl -sS"));
        // The line alone, as somebody copies it into a new shell.
        let script = format!("{}\n:", line.expect("a curl line"));
        let (sent, _) = curl_arguments(&script, &[("flag_id0", "7")]);
        assert!(sent.is_empty(), "{sent:?}");
    }

    #[test]
    fn a_script_without_a_value_in_a_url_defines_no_encoding() {
        let script = export_curl(&CliData {
            commands: vec![command("get-items", "GET", "/items")],
            ..shop()
        });
        assert!(!script.contains("url_encode"), "{script}");
    }

    #[rstest]
    #[case::json(
        CliCommand {
            body: Some(CliBody {
                json: Some(record([
                    ("a'b $(touch z)", optional(CliParamKind::String)),
                    ("say \"hi\"", optional(CliParamKind::Bool)),
                    ("PATH", optional(CliParamKind::Array)),
                ])),
                form: None,
            }),
            ..command("post-items", "POST", "/items")
        },
        &[
            ("flag_a_b___touch_z_", "it's $(touch x) `touch y` & 50% \\\\"),
            ("flag_say__hi_", "true"),
            ("flag_PATH", r#"["a b",1]"#),
        ],
        &[r#"{"a'b $(touch z)":"it's $(touch x) `touch y` & 50% \\","say \"hi\"":true,"PATH":["a b",1]}"#],
    )]
    #[case::form(
        CliCommand {
            body: Some(CliBody {
                json: None,
                form: Some(record([
                    ("user name", optional(CliParamKind::String)),
                    ("a'$(touch z)", optional(CliParamKind::String)),
                ])),
            }),
            ..command("post-login", "POST", "/login")
        },
        &[
            ("flag_user_name", "it's $(touch x) `touch y` & 50% \"\\"),
            ("flag_a___touch_z_", "2"),
        ],
        &[
            r#"user%20name=it's $(touch x) `touch y` & 50% "\"#,
            "a'%24(touch%20z)=2",
        ],
    )]
    #[case::header(
        CliCommand {
            headers: record([("x-tenant", optional(CliParamKind::String))]),
            ..command("get-items", "GET", "/items")
        },
        &[("flag_x_tenant", "it's $(touch x) `touch y` & 50% \"\\")],
        &[r#"x-tenant: it's $(touch x) `touch y` & 50% "\"#],
    )]
    fn an_exported_line_sends_the_value_of_each_variable_and_runs_nothing(
        #[case] command: CliCommand,
        #[case] variables: &[(&str, &str)],
        #[case] expected: &[&str],
    ) {
        let data = CliData {
            commands: vec![command],
            ..shop()
        };
        let script = export_curl(&data);
        let (sent, files) = curl_arguments(&script, variables);
        for argument in expected {
            assert!(
                sent.iter().any(|sent| sent == argument),
                "{argument} is not in {sent:#?} of:\n{script}"
            );
        }
        assert_eq!(files, ["api.curl.sh"], "{script}");
    }

    #[test]
    fn two_names_of_one_command_never_share_a_variable() {
        let flag = optional(CliParamKind::String);
        let command = CliCommand {
            query: record([("user-id", flag), ("x_page", flag)]),
            headers: record([("x-page", flag)]),
            body: Some(CliBody {
                json: Some(record([
                    ("user_id", flag),
                    ("\u{00fc}1", flag),
                    ("\u{00e4}1", flag),
                    ("user-id", flag),
                ])),
                form: None,
            }),
            ..command("post-items", "POST", "/items")
        };
        let script = export_curl(&CliData {
            commands: vec![command],
            ..shop()
        });
        let (sent, _) = curl_arguments(
            &script,
            &[
                ("flag_x_page", "1"),
                ("flag_x_page_2", "2"),
                ("flag_user_id", "a"),
                ("flag_user_id_2", "b"),
                ("flag__1", "c"),
                ("flag__1_2", "d"),
            ],
        );
        let body = "{\"user_id\":\"b\",\"\u{00fc}1\":\"c\",\"\u{00e4}1\":\"d\",\"user-id\":\"a\"}";
        let url = "https://shop.example/items?user-id=a&x_page=1";
        for argument in [url, "x-page: 2", body] {
            assert!(sent.iter().any(|sent| sent == argument), "{sent:#?}");
        }
    }

    #[test]
    fn only_a_script_with_a_json_text_field_says_how_to_escape_one() {
        let of = |kind| {
            let command = CliCommand {
                body: Some(CliBody {
                    json: Some(record([("n", optional(kind))])),
                    form: None,
                }),
                ..command("post-items", "POST", "/items")
            };
            export_curl(&CliData {
                commands: vec![command],
                ..shop()
            })
            .contains("# Escape the value of a JSON text field")
        };
        assert_eq!(
            (of(CliParamKind::String), of(CliParamKind::Int)),
            (true, false)
        );
    }

    #[test]
    fn a_line_break_in_a_listed_path_stays_in_its_comment() {
        let data = CliData {
            commands: vec![command("get-x", "GET", "/api/x\ntouch pwned\r\nid")],
            ..shop()
        };
        let script = export_curl(&data);
        assert!(
            script
                .lines()
                .all(|line| line.is_empty() || line.starts_with('#') || line.starts_with("curl ")),
            "{script}"
        );
    }

    #[test]
    fn a_header_flag_is_listed_and_exported_as_a_header() {
        let listed = CliCommand {
            headers: record([("idempotency-key", optional(CliParamKind::String))]),
            ..command("post-checkout", "POST", "/api/checkout")
        };
        let data = CliData {
            site: "shop".to_owned(),
            title: "shop.example".to_owned(),
            base_url: "https://shop.example".to_owned(),
            commands: vec![listed],
            writes: false,
        };
        assert_eq!(
            describe_cli(&data, None).lines().nth(6),
            Some("  --idempotency-key string header")
        );
        assert!(export_curl(&data).contains(r#"-H 'idempotency-key: '"$flag_idempotency_key""#));
        let example: Value =
            serde_json::from_str(&cli_run_example("r1", &data.commands[0], &Record::new()))
                .expect("JSON");
        assert_eq!(example["inputs"], json!({ "idempotency-key": "" }));
    }

    #[test]
    fn a_query_field_with_a_secret_name_stays_a_flag() {
        let data = compile(&[call(
            "get",
            "https://shop.example/api/verify?email=ada@example.test&token=t0ken-value",
        )]);
        let command = &data.commands[0];
        let flag = Some(&optional(CliParamKind::String));
        assert_eq!(
            (command.query.get("email"), command.query.get("token")),
            (flag, flag)
        );
        let filled = captured_flag_values(
            command,
            &[CapturedFlagSource {
                url: "https://shop.example/api/verify?email=ada@example.test&token=t0ken-value"
                    .to_owned(),
                request_post_data: None,
                request_headers: None,
            }],
        );
        assert_eq!(filled.get("token"), None);
    }

    #[test]
    fn get_users_delete_is_write() {
        let data = compile(&[CapturedCall {
            status: Some(200),
            ..call("del", "https://shop.example/users/delete")
        }]);
        assert_eq!(data.commands[0].effect, CliEffect::Write);
    }

    #[test]
    fn names_sets_command_name_per_request_id() {
        let opts = CompileOptions {
            names: Some(strings([("s1", "Search Titles!")])),
            ..CompileOptions::default()
        };
        let calls = [call(
            "s1",
            "https://en.wikipedia.org/w/rest.php/v1/search/title?q=x&limit=10",
        )];
        let data = compile_cli(&calls, &opts).expect("compiles");
        assert_eq!(data.commands[0].name, "search-titles");
    }

    #[test]
    fn given_name_does_not_change_effect_judgment() {
        let opts = CompileOptions {
            names: Some(strings([("del", "search")])),
            ..CompileOptions::default()
        };
        let calls = [CapturedCall {
            status: Some(200),
            ..call("del", "https://shop.example/users/delete")
        }];
        let data = compile_cli(&calls, &opts).expect("compiles");
        assert_eq!(data.commands[0].name, "search");
        assert_eq!(data.commands[0].effect, CliEffect::Write);
    }

    #[test]
    fn duplicate_or_empty_given_names_follow_auto_naming_rule() {
        let opts = CompileOptions {
            names: Some(strings([("a", "list"), ("b", "list"), ("c", "!!!")])),
            ..CompileOptions::default()
        };
        let calls = [
            call("a", "https://shop.example/api/items"),
            call("b", "https://shop.example/api/orders"),
            call("c", "https://shop.example/api/cart"),
        ];
        let data = compile_cli(&calls, &opts).expect("compiles");
        assert_eq!(names(&data), ["list", "list-x", "get-api-cart"]);
    }

    #[test]
    fn curl_export_leaves_user_agent_slot_identifying_the_client() {
        let data = compile(&[call(
            "s1",
            "https://en.wikipedia.org/w/rest.php/v1/search/title?q=x",
        )]);
        let exported = export_curl(&data);
        assert!(exported.lines().any(|line| {
            line.strip_prefix("# UA ")
                .is_some_and(|rest| rest.contains("User-Agent"))
        }));
        assert!(exported.contains("curl -sS -A \"$UA\" -X GET"));
    }

    fn run_body(body: &str) -> CliRunBody {
        CliRunBody {
            status: Some(200),
            body: Some(body.to_owned()),
            ..CliRunBody::default()
        }
    }

    #[test]
    fn returns_body_for_viewer_when_run_result_is_whole_json() {
        let body = r#"{"pages":[{"title":"Web browser"}]}"#;
        assert_eq!(run_json_body(&run_body(body)), Some(body));
        assert_eq!(run_json_body(&run_body(" [1,2] ")), Some(" [1,2] "));
    }

    #[test]
    fn cut_body_html_and_extract_results_are_not_sent_to_json_viewer() {
        let cut = CliRunBody {
            body_cut: Some(true),
            ..run_body(r#"{"pages":["#)
        };
        assert_eq!(run_json_body(&cut), None);
        assert_eq!(
            run_json_body(&run_body("<html><body>hi</body></html>")),
            None
        );
        let extracted = CliRunBody {
            items: Some(vec![strings([("title", "x")])]),
            ..run_body(r#"{"a":1}"#)
        };
        assert_eq!(run_json_body(&extracted), None);
        assert_eq!(run_json_body(&run_body("{not json}")), None);
        let no_body = CliRunBody {
            status: Some(200),
            ..CliRunBody::default()
        };
        assert_eq!(run_json_body(&no_body), None);
    }

    #[test]
    fn empty_request_id_is_not_evidence() {
        let data = compile(&[
            call("", "https://shop.example/api/health"),
            call("   ", "https://shop.example/api/health"),
        ]);
        assert_eq!(data.commands, []);
    }

    #[test]
    fn writes_off_blocks_write_runs_without_building_a_request() {
        let gate = |method: &str, effect: CliEffect, given: &str, writes: bool| {
            let stored = CliCommand {
                effect,
                ..command("ask-it", method, "/items")
            };
            run_gate(&stored, &strings([("q", given)]), writes)
        };
        use CliEffect::{Read, Unknown, Write};
        let plain = Some(WRITES_DISABLED.to_owned());
        assert_eq!(gate("POST", Write, "hat", false), plain);
        assert_eq!(gate("TRACE", Unknown, "hat", false), plain);
        assert_eq!(gate("GET", Read, "hat", false), None);
        assert_eq!(gate("POST", Write, "hat", true), None);
        // A file can call a POST a read. What it calls a write is one without a word too.
        let because = |why: &str| Some(format!("{WRITES_DISABLED}: {why}"));
        assert_eq!(
            gate("POST", Read, "hat", false),
            because("a POST counts as a write")
        );
        assert_eq!(
            gate("GET", Write, "hat", false),
            because("it is marked \"write\"")
        );
        let by_word =
            format!("{WRITES_DISABLED}: this looks like a write, since --q holds \"delete\"");
        for effect in [Read, Write] {
            assert_eq!(
                gate("GET", effect, "deleteuser", false),
                Some(by_word.clone())
            );
            assert_eq!(gate("GET", effect, "deleteuser", true), None);
        }
    }

    #[test]
    fn a_refusal_names_each_place_of_a_change_and_nothing_of_a_value() {
        let owned = |given: &[(&str, &str)]| -> Record<String> {
            let pairs = given.iter();
            pairs
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect()
        };
        let why = |path: &str, given: &[(&str, &str)]| {
            let said = run_gate(&command("ask-it", "GET", path), &owned(given), false);
            said.unwrap_or_default()
                .replace(WRITES_DISABLED, "")
                .replace(": this looks like a write, since ", "")
        };
        for (path, given, said) in [
            (
                "/users/deleteuser",
                &[][..],
                r#"its address holds "delete""#,
            ),
            ("/items", &[("q", "save")], r#"--q holds "save""#),
            (
                "/items/{id0}",
                &[("id0", "x9removeall")],
                r#"--id0 holds "remove""#,
            ),
            (
                "/items",
                &[("deleteuser", "7")],
                r#"--deleteuser holds "delete""#,
            ),
            ("/session", &[("sign", "out")], r#"--sign holds "sign-out""#),
            (
                "/graphql",
                &[("query", "mutation { a }")],
                r#"--query holds "mutation""#,
            ),
            (
                "/logout",
                &[("page", "2"), ("q", "please delete s3cret")],
                r#"--q holds "delete" and its address holds "logout""#,
            ),
        ] {
            let read = CliCommand {
                effect: CliEffect::Read,
                ..command("ask-it", "GET", path)
            };
            assert_eq!(run_effect(&read, &owned(given)), CliEffect::Write);
            assert_eq!(why(path, given), said, "{path} {given:?}");
        }
    }

    #[test]
    fn extract_is_stored_as_selector_and_fields_with_limit_1_to_20() {
        let parsed = parse_extract(&json!({
            "selector": "a[data-heatmap-target=\".nblg\"]",
            "fields": [
                { "name": "title", "selector": ".headline" },
                { "name": "link", "attr": "href" },
                { "name": "label", "attr": "text" }
            ]
        }));
        let extract = parsed.expect("ok").expect("extract");
        assert_eq!(extract.limit, 5);
        assert_eq!(extract.fields[1], field("link", None, Some("href")));
        assert_eq!(extract.fields[2], field("label", None, None));
        let title = json!([{ "name": "title" }]);
        assert!(parse_extract(&json!({ "selector": "a", "limit": 20, "fields": title })).is_ok());
        assert!(parse_extract(&json!({ "selector": "a", "limit": 21, "fields": title })).is_err());
        assert!(parse_extract(&json!({ "selector": "a", "limit": 0, "fields": title })).is_err());
        assert!(parse_extract(&json!({ "fields": title })).is_err());
        assert!(parse_extract(&json!({ "selector": "a\nb", "fields": title })).is_err());
        let twice = json!([{ "name": "title" }, { "name": "title" }]);
        assert!(parse_extract(&json!({ "selector": "a", "fields": twice })).is_err());
    }

    #[test]
    fn broken_extract_drops_from_command_but_describe_and_curl_keep_only_selector() {
        let command = CliCommand {
            desc: "search".to_owned(),
            query: record([("query", optional(CliParamKind::String))]),
            extract: Some(CliExtract {
                selector: "article h1".to_owned(),
                limit: 5,
                fields: vec![
                    field("title", None, None),
                    field("link", None, Some("href")),
                ],
            }),
            ..command("get-search", "GET", "/search")
        };
        let data = CliData {
            site: "example".to_owned(),
            title: "example".to_owned(),
            base_url: "https://example.test".to_owned(),
            commands: vec![command.clone()],
            writes: false,
        };
        let described = describe_cli(&data, Some("get-search"));
        assert!(described.contains("extract: article h1  limit 5"));
        assert!(described.contains("title text"));
        assert!(described.contains("link attr href"));
        let exported = export_curl(&data);
        assert!(exported.contains("# selector: article h1"));
        assert!(exported.contains("# reads 5: title, link"));
        assert!(!exported.contains("Cookie"));
        let broken = CliCommand {
            extract: Some(CliExtract {
                selector: String::new(),
                limit: 5,
                fields: Vec::new(),
            }),
            ..command.clone()
        };
        assert_eq!(attach_extract(broken).extract, None);
        let kept = attach_extract(command).extract;
        assert_eq!(
            kept.map(|extract| extract.selector).as_deref(),
            Some("article h1")
        );
    }

    #[test]
    fn run_example_holds_only_id_command_flags_and_drops_captured_secrets() {
        let command = CliCommand {
            desc: "search".to_owned(),
            query: record(
                ["ssc", "where", "query", "token"]
                    .map(|name| (name, optional(CliParamKind::String))),
            ),
            ..command("get-searchnaver", "GET", "/search.naver")
        };
        let captured = captured_flag_values(
            &command,
            &[CapturedFlagSource {
                url: "https://search.naver.com/search.naver?ssc=tab.blog.all&where=blog&query=%EC%A0%9C%EC%A3%BC%EB%8F%84+%EB%A7%9B%EC%A7%91&token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.signaturevalue".to_owned(),
                request_post_data: None,
                request_headers: Some(strings([("cookie", "NID_SES=secret")])),
            }],
        );
        assert_eq!(
            captured,
            strings([
                ("ssc", "tab.blog.all"),
                ("where", "blog"),
                ("query", "제주도 맛집")
            ])
        );
        assert!(!captured.contains_key("token"));
        let example = cli_run_example("wmvew9vxip06nak", &command, &captured);
        let parsed: Value = serde_json::from_str(&example).expect("json");
        assert_eq!(
            parsed,
            json!({
                "id": "wmvew9vxip06nak",
                "command": "get-searchnaver",
                "inputs": { "ssc": "tab.blog.all", "where": "blog", "query": "제주도 맛집", "token": "" }
            })
        );
        assert!(!parsed.to_string().to_lowercase().contains("cookie"));
        let blank = cli_run_example("wmvew9vxip06nak", &command, &Record::new());
        let blank: Value = serde_json::from_str(&blank).expect("json");
        assert_eq!(blank["inputs"]["query"], "");
    }

    #[test]
    fn keeps_only_head_of_html_body_and_leaves_json_body_as_is() {
        let html = format!(
            "<!doctype html><html><body>{}</body></html>",
            "x".repeat(RAW_PREVIEW_CHARS)
        );
        let cut = present_raw_body(&html, true);
        assert!(cut.body_cut);
        assert_eq!(utf16_len(&cut.body), RAW_PREVIEW_CHARS);
        let json = r#"{"name":"rever"}"#;
        assert_eq!(
            present_raw_body(json, false),
            PresentedBody {
                body: json.to_owned(),
                body_cut: false
            }
        );
        let long = format!("{json}{}", "y".repeat(2_000));
        assert!(!present_raw_body(&long, false).body_cut);
    }

    #[test]
    fn scrubs_extract_value_secrets_and_selector_enters_script_only_as_string() {
        let items = scrub_extract_items(
            &[
                strings([
                    ("title", "Bearer abcdefghijklmnop"),
                    ("token", "visible-token"),
                ]),
                strings([("link", "https://blog.example/1")]),
            ],
            &[],
        );
        assert_eq!(items[0]["title"], "Bearer ****");
        assert_eq!(items[0]["token"], "****");
        assert_eq!(items[1]["link"], "https://blog.example/1");
        let ordered = scrub_extract_items(
            &[strings([
                ("link", "https://blog.example/1"),
                ("title", "제목"),
            ])],
            &[
                field("title", None, None),
                field("link", None, Some("href")),
            ],
        );
        assert_eq!(keys(&ordered[0]), ["title", "link"]);
        let selector = r#"a[href="x"]</script>"#;
        let expr = build_extract_expression(&ExtractSpec {
            url: "https://search.example/search".to_owned(),
            method: "GET".to_owned(),
            headers: Record::new(),
            body: None,
            extract: CliExtract {
                selector: selector.to_owned(),
                limit: 5,
                fields: vec![
                    field("title", Some(".h"), None),
                    field("link", None, Some("href")),
                ],
            },
        });
        assert!(expr.contains(&serde_json::to_string(selector).expect("json")));
        assert!(expr.contains("credentials: 'include'"));
        assert!(expr.contains(EXTRACT_NOTE_NONE));
        assert!(!expr.contains("Cookie"));
        assert!(!expr.contains("eval("));
    }

    // ── Not in the TypeScript tests. Expected values were read off the TypeScript. ──

    #[test]
    fn finds_risky_words_behind_camel_case_and_percent_encoding() {
        for risky in [
            "deleteUser",
            "%64elete",
            "x1Add",
            "logOut",
            "markAsRead",
            "MARKREAD",
            "blog-outline",
            "sign+out",
            "sign_out",
            "logOff",
            "markRead",
            // A broken escape hides nothing beside it.
            "/%/%6Cogout",
            "/%FF/%6Cogout",
        ] {
            assert!(dangerous_intent(risky), "{risky}");
        }
        // It is no separator.
        for harmless in ["getUsers", "address", "signature", "%zzsave", ""] {
            assert!(!dangerous_intent(harmless), "{harmless}");
        }
    }

    #[test]
    fn secret_fields_are_judged_by_suffix_ignoring_separators() {
        for secret in [
            "X-CSRF-Token",
            "oauth",
            "session_id",
            "API-KEY",
            "csrf_token",
        ] {
            assert!(secret_field(secret), "{secret}");
        }
        for plain in ["pass", "sessions", "secretary", "q", ""] {
            assert!(!secret_field(plain), "{plain}");
        }
    }

    #[test]
    fn static_assets_ignore_extension_case() {
        assert!(static_asset("/a.JS"));
        assert!(static_asset("/x.map"));
        assert!(!static_asset("/a.json"));
        assert!(!static_asset("/x.jsx"));
    }

    #[rstest]
    #[case("/font/pdf/a.otf")]
    #[case("/f/a.TTF")]
    #[case("/f/a.eot")]
    #[case("/m/a.wasm")]
    #[case("/i/a.webp")]
    #[case("/i/a.avif")]
    #[case("/v/a.mp4")]
    #[case("/_next/static/development/_devPagesManifest.json")]
    #[case("/_next/static/chunks/app.txt")]
    #[case("/__nextjs_original-stack-frames")]
    #[case("/_next/webpack-hmr")]
    fn fonts_binaries_and_next_dev_tooling_are_static(#[case] path: &str) {
        assert!(static_asset(path), "{path}");
    }

    #[rstest]
    #[case("/_next/data/build/posts.json")]
    #[case("/_next/data/build/posts/12.json")]
    #[case("/api/next/static")]
    fn next_data_and_api_paths_are_not_static(#[case] path: &str) {
        assert!(!static_asset(path), "{path}");
    }

    #[test]
    fn a_fetched_font_or_dev_manifest_makes_no_command() {
        let data = compile(&[
            call("a", "https://t.example/font/pdf/a.otf"),
            call(
                "b",
                "https://t.example/_next/static/development/_devPagesManifest.json",
            ),
            post(
                "c",
                "https://t.example/__nextjs_original-stack-frames",
                "{}",
            ),
            call("d", "https://t.example/_next/data/build/posts.json"),
        ]);
        assert_eq!(paths(&data), ["/_next/data/build/posts.json"]);
    }

    #[test]
    fn any_id_shape_with_an_extension_folds_into_one_route() {
        let data = compile(&[
            call(
                "a",
                &format!("https://t.example/_next/data/b/posts/{UUID}.json"),
            ),
            call(
                "b",
                &format!("https://t.example/_next/data/b/posts/{UUID_2}.json"),
            ),
            call("c", "https://t.example/kits/KIT-1.json"),
            call("d", "https://t.example/kits/KIT-2.json"),
            call("e", "https://t.example/blobs/0123456789abcdef0123.json"),
        ]);
        assert_eq!(
            paths(&data),
            [
                "/_next/data/b/posts/{id0}.json",
                "/kits/{id0}.json",
                "/blobs/{id0}.json"
            ]
        );
        assert_eq!(data.commands[0].evidence_request_ids, ["a", "b"]);
    }

    #[test]
    fn a_letter_and_a_number_before_the_ending_of_a_program_is_its_name() {
        // Sealed answers all look the same.
        let sealed = r#"{"iv":"a","data":"b"}"#;
        let paths_of = |names: &[&str]| {
            let urls: Vec<String> = names
                .iter()
                .map(|name| format!("https://t.test/x/acct/{name}"))
                .collect();
            let calls: Vec<(&str, &str)> = urls.iter().map(|url| (url.as_str(), sealed)).collect();
            compiled_paths(&calls).len()
        };
        for ending in ["act", "do", "jsp", "php", "aspx"] {
            let names = ["ABC1010", "ABC1125", "ABC1340"].map(|name| format!("{name}.{ending}"));
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            assert_eq!(paths_of(&names), 3, "{ending}");
        }
        // An ending that nobody knows, and that all calls of the site have.
        assert_eq!(paths_of(&["A-1.xyz", "A-2.xyz", "A-3.xyz", "B-1.xyz"]), 4);
        // Digits alone are an id, and so is the name of a document.
        assert_eq!(paths_of(&["1010.act", "1125.act", "1340.act"]), 1);
        assert_eq!(paths_of(&["ABC1010.json", "ABC1125.json"]), 1);
        assert!(names_a_program("ABC1010.act") && !names_a_program("12.act"));
        assert!(!names_a_program("ABC1010.json") && !names_a_program("act"));
    }

    #[test]
    fn a_query_key_that_copies_a_path_parameter_is_no_flag() {
        let data = compile(&[
            call(
                "a",
                &format!("https://t.example/_next/data/b/posts/{UUID}.json?id={UUID}&tab=info"),
            ),
            call(
                "b",
                &format!("https://t.example/_next/data/b/posts/{UUID_2}.json?id={UUID_2}"),
            ),
        ]);
        assert_eq!(data.commands.len(), 1);
        let query: Vec<&str> = data.commands[0].query.keys().map(String::as_str).collect();
        assert_eq!(query, ["tab"]);
    }

    #[test]
    fn a_query_key_that_differs_from_the_path_once_stays_a_flag() {
        let data = compile(&[
            call("a", "https://t.example/users/12?ref=12"),
            call("b", "https://t.example/users/13?ref=home"),
            call("c", "https://t.example/plain?ref=plain"),
        ]);
        assert!(data.commands[0].query.contains_key("ref"));
        assert!(data.commands[1].query.contains_key("ref"));
    }

    /// One call is all a compile may see. A key equal to the path value by chance, or
    /// one an API outside a Next.js data route may read, stays a flag.
    #[rstest]
    #[case("https://t.example/forums/1/threads?page=1&limit=20", "page")]
    #[case("https://t.example/items/20?limit=20", "limit")]
    #[case("https://t.example/_next/data/b/forums/1.json?page=1", "page")]
    #[case(
        "https://t.example/orgs/550e8400-e29b-41d4-a716-446655440000/members?org=550e8400-e29b-41d4-a716-446655440000",
        "org"
    )]
    fn a_single_call_keeps_a_query_key_that_equals_the_path(#[case] url: &str, #[case] key: &str) {
        let data = compile(&[call("a", url)]);
        assert!(data.commands[0].query.contains_key(key), "{url}");
    }

    #[test]
    fn masks_bearer_and_jwt_with_javascript_word_boundary_and_space_rules() {
        assert_eq!(scrub_secrets("Bearer abcdefgh12== x"), "Bearer **** x");
        // "é" is not a word character in JavaScript, so a boundary follows it.
        assert_eq!(scrub_secrets("éBearer abcdefgh"), "éBearer ****");
        assert_eq!(scrub_secrets("xBearer abcdefgh"), "xBearer abcdefgh");
        assert_eq!(scrub_secrets("Bearer abcdefg"), "Bearer abcdefg");
        assert_eq!(scrub_secrets("Bearer\u{feff}abcdefgh"), "Bearer ****");
        assert_eq!(
            scrub_secrets("Bearer\u{85}abcdefgh"),
            "Bearer\u{85}abcdefgh"
        );
        assert_eq!(
            scrub_secrets("eyJhbGciOiJIUzI1NiJ9.abc.def tail"),
            "**** tail"
        );
    }

    #[test]
    fn over_limit_keeps_json_responses_first_and_out_of_range_limit_is_20() {
        let limited = |calls: &[CapturedCall], limit: i64| {
            let opts = CompileOptions {
                limit: Some(limit),
                ..CompileOptions::default()
            };
            compile_cli(calls, &opts).expect("compiles")
        };
        let mixed = [
            // Words with a number: `p1` alone would be one id and so one command.
            call("1", "https://t.example/page1"),
            call("2", "https://t.example/page2"),
            CapturedCall {
                mime_type: Some("Application/JSON".to_owned()),
                ..call("3", "https://t.example/page3")
            },
            CapturedCall {
                response_body: Some("\u{feff} [1]".to_owned()),
                ..call("4", "https://t.example/page4")
            },
        ];
        assert_eq!(paths(&limited(&mixed, 2)), ["/page3", "/page4"]);
        assert_eq!(
            paths(&limited(&mixed, 4)),
            ["/page1", "/page2", "/page3", "/page4"]
        );
        let many: Vec<CapturedCall> = (0..25)
            .map(|i| call(&format!("r{i}"), &format!("https://t.example/page{i}")))
            .collect();
        assert_eq!(compile(&many).commands.len(), 20);
        assert_eq!(limited(&many, 0).commands.len(), 20);
        assert_eq!(limited(&many, 101).commands.len(), 20);
        assert_eq!(limited(&many, 100).commands.len(), 25);
    }

    #[test]
    fn base_url_filters_other_origins_and_defaults_site_and_title() {
        let calls = [
            call("1", "https://a.example/x"),
            CapturedCall {
                status: Some(500),
                ..call("2", "https://b.example:8443/y")
            },
        ];
        let opts = CompileOptions {
            base_url: Some("https://B.example:8443/some/path?x=1".to_owned()),
            ..CompileOptions::default()
        };
        let data = compile_cli(&calls, &opts).expect("compiles");
        assert_eq!(data.site, "b-example-8443");
        assert_eq!(data.title, "b-example-8443");
        assert_eq!(data.base_url, "https://b.example:8443");
        assert_eq!(paths(&data), ["/y"]);
        assert_eq!(
            data.commands[0].desc,
            "Observed GET 1 time(s), last status 500."
        );

        let named = CompileOptions {
            site: Some("My Site!!".to_owned()),
            title: Some("Shop".to_owned()),
            ..CompileOptions::default()
        };
        let data = compile_cli(&calls, &named).expect("compiles");
        assert_eq!(
            (data.site.as_str(), data.title.as_str()),
            ("my-site", "Shop")
        );
        assert_eq!(data.base_url, "https://a.example");
        assert_eq!(paths(&data), ["/x", "/y"]);
        let origins: Vec<_> = data.commands.iter().map(|c| c.origin.as_deref()).collect();
        assert_eq!(origins, [None, Some("https://b.example:8443")]);

        let empty = compile(&[]);
        assert_eq!((empty.site.as_str(), empty.base_url.as_str()), ("site", ""));
    }

    /// A page calls the API of another host, or two tabs are open: a command goes where it
    /// was captured and nowhere else.
    #[test]
    fn a_command_of_another_origin_goes_to_its_own() {
        let data = compile(&[
            call("1", "https://shop.example/api/cart"),
            post(
                "2",
                "https://api.other.example:8443/v1/users/7?a=1",
                r#"{"n":1}"#,
            ),
        ]);
        let other = "https://api.other.example:8443";
        let built = |at: usize, inputs: &Record<String>| {
            build_cli_request(&data.base_url, &data.commands[at], inputs).map(|built| built.url)
        };
        assert_eq!(
            built(0, &Record::new()),
            Ok("https://shop.example/api/cart".to_owned())
        );
        assert_eq!(
            built(1, &strings([("id0", "9"), ("a", "2")])),
            Ok(format!("{other}/v1/users/9?a=2"))
        );
        let described = describe_cli(&data, None);
        assert!(
            described.contains("  GET /api/cart\n")
                && described.contains(&format!("  POST {other}/v1/users/{{id0}}\n")),
            "{described}"
        );
        // BASE is of the first origin. The other line has its own address in it.
        let script = export_curl(&data);
        assert!(
            script.contains(&format!("  POST {other}/v1/users/{{id0}}  ")),
            "{script}"
        );
        let (sent, _) = curl_arguments(&script, &[("flag_id0", "9"), ("flag_n", "1")]);
        for url in [
            "https://shop.example/api/cart".to_owned(),
            format!("{other}/v1/users/9?a="),
        ] {
            assert!(sent.contains(&url), "{url}: {sent:?}");
        }
        // A CLI of one origin says nothing of it, as before.
        let saved = serde_json::to_value(&data).expect("writes");
        assert_eq!(saved["commands"][0].get("origin"), None);
        assert_eq!(saved["commands"][1]["origin"], other);
        let read: CliData = serde_json::from_value(saved).expect("reads back");
        assert_eq!(read, data);
    }

    #[test]
    fn invalid_base_url_or_originless_url_is_an_error() {
        let calls = [call("1", "https://a.example/x")];
        let bad = CompileOptions {
            base_url: Some("nope".to_owned()),
            ..CompileOptions::default()
        };
        assert_eq!(compile_cli(&calls, &bad), Err("Invalid URL".to_owned()));
        // A data: URL has the origin "null", which the site name can't be read from.
        let data_url = [call("d", "data:application/json,{\"a\":1}")];
        assert_eq!(
            compile_cli(&data_url, &CompileOptions::default()),
            Err("Invalid URL".to_owned())
        );
        let named = CompileOptions {
            site: Some("data".to_owned()),
            ..CompileOptions::default()
        };
        let data = compile_cli(&data_url, &named).expect("compiles");
        assert_eq!(data.base_url, "null");
        // A call whose URL does not parse is skipped, not an error.
        assert_eq!(
            compile(&[call("x", "not a url"), call("y", "/relative")]).commands,
            []
        );
    }

    #[test]
    fn numeric_uuid_and_long_hex_segments_become_id_slots() {
        let calls: Vec<CapturedCall> = [
            "/u/123",
            "/u/123abc",
            "/u/0123456789abcde",
            "/u/0123456789ABCDEF",
            "/u/550E8400-E29B-41D4-A716-446655440000",
            "/a/1/b/2",
            "/",
        ]
        .iter()
        .enumerate()
        .map(|(i, path)| call(&format!("p{i}"), &format!("https://t.example{path}")))
        .collect();
        let data = compile(&calls);
        assert_eq!(
            names(&data),
            [
                "get-u-id0",
                "get-u-123abc",
                "get-u-0123456789abcde",
                "get-a-id0-b-id1",
                "get-root"
            ]
        );
        assert_eq!(
            paths(&data),
            [
                "/u/{id0}",
                "/u/123abc",
                "/u/0123456789abcde",
                "/a/{id0}/b/{id1}",
                "/"
            ]
        );
        assert_eq!(data.commands[0].evidence_request_ids, ["p0", "p3", "p4"]);
        assert_eq!(
            data.commands[3].params,
            record(["id0", "id1"].map(|name| (name, param(CliParamKind::String, true))))
        );
    }

    #[test]
    fn an_id_of_letters_and_digits_in_a_path_becomes_a_flag() {
        let calls: Vec<CapturedCall> = [
            "/api/products/KIT-1",
            "/api/checkout/ck_7003/address",
            "/api/users/u6/follow",
            "/api/posts/p40/like",
        ]
        .iter()
        .enumerate()
        .map(|(i, path)| call(&format!("p{i}"), &format!("https://t.example{path}")))
        .collect();
        let data = compile(&calls);
        assert_eq!(
            paths(&data),
            [
                "/api/products/{id0}",
                "/api/checkout/{id0}/address",
                "/api/users/{id0}/follow",
                "/api/posts/{id0}/like",
            ]
        );
    }

    #[test]
    fn calls_that_differ_in_such_an_id_are_one_command() {
        let data = compile(&[
            call("a", "https://t.example/api/products/KIT-1"),
            call("b", "https://t.example/api/products/KIT-2"),
            call("c", "https://t.example/api/products/KIT-1/reviews"),
            call("d", "https://t.example/api/products/KIT-2/reviews"),
        ]);
        assert_eq!(
            names(&data),
            ["get-api-products-id0", "get-api-products-id0-reviews"]
        );
        assert_eq!(data.commands[0].evidence_request_ids, ["a", "b"]);
        assert_eq!(data.commands[1].evidence_request_ids, ["c", "d"]);
    }

    #[test]
    fn numeric_file_stems_share_a_parameter_but_keep_the_extension() {
        let calls = [
            call("a", "https://t.example/frames/12.bin"),
            call("b", "https://t.example/frames/24.bin"),
            call("c", "https://t.example/frames/12.csv"),
            call("d", "https://t.example/frames/3.14"),
            call("e", "https://t.example/frames/index.bin"),
        ];
        let data = compile(&calls);
        assert_eq!(
            paths(&data),
            [
                "/frames/{id0}.bin",
                "/frames/{id0}.csv",
                "/frames/3.14",
                "/frames/index.bin"
            ]
        );
        let values = captured_flag_values(
            &data.commands[0],
            &[CapturedFlagSource {
                url: calls[0].url.clone(),
                ..Default::default()
            }],
        );
        assert_eq!(values["id0"], "12");
    }

    #[test]
    fn version_like_members_need_a_collection_and_distinct_successful_reads() {
        let read = |id, url| CapturedCall {
            mime_type: Some("application/json".into()),
            status: Some(200),
            ..call(id, url)
        };
        let mut calls = vec![
            read("a", "https://t.example/api/records/v4"),
            read("b", "https://t.example/api/records/v6"),
            read("c", "https://t.example/api/records/v8"),
        ];
        assert_eq!(compile(&calls).commands.len(), 3);
        calls.push(read("index", "https://t.example/api/records?limit=3"));
        calls.push(read("d", "https://t.example/api/records/v4/notes"));
        calls.push(read("e", "https://t.example/api/records/v6/notes"));
        let data = compile(&calls);
        assert_eq!(
            paths(&data),
            [
                "/api/records/{id0}",
                "/api/records",
                "/api/records/{id0}/notes"
            ]
        );
        assert_eq!(data.commands[0].evidence_request_ids, ["a", "b", "c"]);
        calls[2].status = Some(404);
        calls.push(read("f", "https://t.example/api/records/v4"));
        calls.push(read("g", "https://other.example/api/records/v9"));
        assert_eq!(paths(&compile(&calls))[0], "/api/records/v4");
    }

    fn tool_call(id: &str, url: &str, body: &str) -> CapturedCall {
        CapturedCall {
            status: Some(200),
            mime_type: Some("application/json".to_owned()),
            response_body: Some(body.to_owned()),
            ..call(id, url)
        }
    }

    fn compiled_paths(urls: &[(&str, &str)]) -> Vec<String> {
        let calls: Vec<_> = urls
            .iter()
            .enumerate()
            .map(|(i, (url, body))| tool_call(&i.to_string(), url, body))
            .collect();
        let mut out: Vec<String> = paths(&compile(&calls))
            .into_iter()
            .map(str::to_owned)
            .collect();
        out.sort();
        out
    }

    const RUN: &str = r#"{"tool":"a","result":{"ok":true}}"#;

    #[test]
    fn three_value_siblings_of_one_shape_fold_into_one_slot() {
        let urls = [
            ("https://t.test/v1/tools/tool01/run", RUN),
            ("https://t.test/v1/tools/tool02/run", RUN),
            ("https://t.test/v1/tools/tool15/run", RUN),
        ];
        assert_eq!(compiled_paths(&urls), ["/v1/tools/{id0}/run"]);
        let data = compile(&urls.map(|(url, body)| tool_call(url, url, body)));
        assert_eq!(data.commands[0].evidence_request_ids.len(), 3);
        assert_eq!(data.commands[0].name, "get-v1-tools-id0-run");
    }

    #[test]
    fn two_siblings_or_three_shapes_stay_apart() {
        let two = [
            ("https://t.test/v1/tools/tool01/run", RUN),
            ("https://t.test/v1/tools/tool02/run", RUN),
        ];
        assert_eq!(compiled_paths(&two).len(), 2);
        let shapes = [
            ("https://t.test/v1/tools/tool01/run", RUN),
            (
                "https://t.test/v1/tools/tool02/run",
                r#"{"tool":"a","result":1}"#,
            ),
            ("https://t.test/v1/tools/tool15/run", r#"{"tool":"a"}"#),
        ];
        assert_eq!(compiled_paths(&shapes).len(), 3);
    }

    #[test]
    fn a_sibling_without_a_shape_does_not_count() {
        let calls = [
            tool_call("1", "https://t.test/v1/tools/tool01/run", RUN),
            tool_call("2", "https://t.test/v1/tools/tool02/run", RUN),
            call("3", "https://t.test/v1/tools/tool15/run"),
        ];
        assert_eq!(compile(&calls).commands.len(), 3);
    }

    #[test]
    fn plain_words_versions_and_first_segments_never_fold() {
        let list = r#"{"items":[{"id":1}],"total":1}"#;
        let words =
            ["users", "orders", "products"].map(|w| (format!("https://t.test/api/{w}"), list));
        let words: Vec<(&str, &str)> = words.iter().map(|(u, b)| (u.as_str(), *b)).collect();
        assert_eq!(compiled_paths(&words).len(), 3);
        let versions = ["v1", "v2", "v3"].map(|v| (format!("https://t.test/api/{v}/status"), list));
        let versions: Vec<(&str, &str)> = versions.iter().map(|(u, b)| (u.as_str(), *b)).collect();
        assert_eq!(compiled_paths(&versions).len(), 3);
        let first = ["app-one", "app-two", "app-three"]
            .map(|a| (format!("https://t.test/{a}/status"), list));
        let first: Vec<(&str, &str)> = first.iter().map(|(u, b)| (u.as_str(), *b)).collect();
        assert_eq!(compiled_paths(&first).len(), 3);
    }

    #[test]
    fn three_slugs_of_one_shape_fold() {
        let article = r#"{"title":"t","body":"b"}"#;
        let urls = [
            ("https://t.test/blog/article/first-post", article),
            ("https://t.test/blog/article/second_post", article),
            ("https://t.test/blog/article/a-third-one", article),
        ];
        assert_eq!(compiled_paths(&urls), ["/blog/article/{id0}"]);
    }

    #[test]
    fn a_numeric_id_folds_the_same_and_a_value_joins_its_slot() {
        let item = r#"{"id":1,"name":"n"}"#;
        assert_eq!(
            compiled_paths(&[("https://t.test/v1/activities/12", item)]),
            ["/v1/activities/{id0}"]
        );
        let urls = [
            ("https://t.test/users/12/files/file01", item),
            ("https://t.test/users/13/files/file02", item),
            ("https://t.test/users/14/files/file03", item),
        ];
        assert_eq!(compiled_paths(&urls), ["/users/{id0}/files/{id1}"]);
    }

    #[test]
    fn a_path_with_two_values_folds_both() {
        let item = r#"{"id":1,"name":"n"}"#;
        let urls: Vec<String> = ["north-gate", "south-gate", "west-gate"]
            .iter()
            .flat_map(|shop| {
                ["red-hat", "blue-hat", "old-hat"]
                    .map(|name| format!("https://t.test/shops/{shop}/items/{name}"))
            })
            .collect();
        let calls: Vec<(&str, &str)> = urls.iter().map(|url| (url.as_str(), item)).collect();
        assert_eq!(compiled_paths(&calls), ["/shops/{id0}/items/{id1}"]);
        // One answer of another shape at a folded path keeps no sibling from folding.
        for other in [r#"{"id":1,"name":"n","owner":null}"#, r#"{"a":"b","c":2}"#] {
            let mut calls = calls.clone();
            calls.push(("https://t.test/shops/12/items/red-hat", other));
            assert_eq!(
                compiled_paths(&calls),
                ["/shops/{id0}/items/{id1}"],
                "{other}"
            );
        }
        // Too few of the second value: it stays.
        assert_eq!(
            compiled_paths(&[calls[0], calls[3], calls[6]]),
            ["/shops/{id0}/items/red-hat"]
        );
    }

    #[test]
    fn a_value_beside_a_slot_with_an_ending_keeps_the_ending() {
        let item = r#"{"id":1,"name":"n"}"#;
        let urls = [
            ("https://t.test/users/1.json", item),
            ("https://t.test/users/bob2.json", item),
            ("https://t.test/users/kim3", item),
        ];
        assert_eq!(compiled_paths(&urls), ["/users/{id0}", "/users/{id0}.json"]);
        assert_eq!(compiled_paths(&urls[..2]), ["/users/{id0}.json"]);
        // `v2` is a version and no value, so `v2.json` is no value either.
        let urls = ["1.json", "v2.json"].map(|name| format!("https://t.test/schema/{name}"));
        assert_eq!(
            compiled_paths(&[(&urls[0], item), (&urls[1], item)]),
            ["/schema/v2.json", "/schema/{id0}.json"]
        );
    }

    #[test]
    fn folded_siblings_keep_what_stands_after_the_value() {
        let item = r#"{"name":"n","size":1}"#;
        let folded = |names: &[&str]| {
            let urls: Vec<String> = names
                .iter()
                .map(|name| format!("https://t.test/files/{name}"))
                .collect();
            let calls: Vec<(&str, &str)> = urls.iter().map(|url| (url.as_str(), item)).collect();
            compiled_paths(&calls)
        };
        assert_eq!(
            folded(&["red-one.json", "blue-two.json", "green-three.json"]),
            ["/files/{id0}.json"]
        );
        // An ending no list knows, shared by all of them.
        assert_eq!(
            folded(&["red-one.v1.list", "blue-two.v1.list", "green-three.v1.list"]),
            ["/files/{id0}.v1.list"]
        );
        assert_eq!(
            folded(&["red-one:state", "blue-two:state", "green-three:state"]),
            ["/files/{id0}:state"]
        );
        // One file among plain values is another address.
        assert_eq!(
            folded(&["red-one", "blue-two", "green-three.json"]),
            ["/files/{id0}", "/files/{id0}.json"]
        );
        // A dot inside the value is no ending.
        assert_eq!(
            folded(&["my-shop.com", "your-shop.net", "their-shop.org"]),
            ["/files/{id0}"]
        );
        // The end of a version or of a time is part of the value.
        assert_eq!(folded(&["1.2.0", "1.3.0", "1.4.0"]), ["/files/{id0}"]);
        assert_eq!(
            folded(&["12-21T00:00:00Z", "12-22T00:00:00Z", "12-23T00:00:00Z"]),
            ["/files/{id0}"]
        );
        // The file type alone does not make a word a value.
        assert_eq!(folded(&["red.json", "blue.json", "green.json"]).len(), 3);
    }

    #[test]
    fn a_slot_with_a_word_behind_it_is_filled_and_exported() {
        let calls = ["red-one", "blue-two", "green-three"]
            .map(|name| tool_call(name, &format!("https://t.test/files/{name}:state"), RUN));
        let data = compile(&calls);
        let command = &data.commands[0];
        assert_eq!(command.path, "/files/{id0}:state");
        let source = CapturedFlagSource {
            url: "https://t.test/files/red-one:state".to_owned(),
            ..CapturedFlagSource::default()
        };
        assert_eq!(captured_flag_values(command, &[source])["id0"], "red-one");
        let curl = export_curl(&data);
        assert!(
            curl.contains(r#"/files/$(url_encode "$flag_id0"):state""#),
            "{curl}"
        );
    }

    #[test]
    fn arrival_order_does_not_change_the_keys() {
        let urls = [
            ("https://t.test/v1/tools/tool01/run", RUN),
            ("https://t.test/v1/tools/search/run", RUN),
            ("https://t.test/v1/tools/tool02/run", RUN),
            ("https://t.test/v1/tools/tool15/run", RUN),
            ("https://t.test/api/users", RUN),
        ];
        let expected = compiled_paths(&urls);
        assert_eq!(
            expected,
            ["/api/users", "/v1/tools/search/run", "/v1/tools/{id0}/run"]
        );
        let mut reversed = urls;
        reversed.reverse();
        assert_eq!(compiled_paths(&reversed), expected);
        reversed.rotate_left(2);
        assert_eq!(compiled_paths(&reversed), expected);
    }

    #[test]
    fn a_body_over_the_cap_has_no_shape_and_never_folds() {
        let big = format!(r#"{{"tool":"a","pad":"{}"}}"#, "x".repeat(SHAPE_BODY_CAP));
        assert!(answer_shape("GET", Some(200), Some(&big)).is_none());
        let urls = ["tool01", "tool02", "tool15"]
            .map(|name| format!("https://t.test/v1/tools/{name}/run"));
        let calls: Vec<_> = urls.iter().map(|url| tool_call(url, url, &big)).collect();
        let (data, shapes, _) = compile_shaped(&calls, &CompileOptions::default(), 20).unwrap();
        assert_eq!(data.commands.len(), 3);
        assert!(shapes.is_empty());
        // Under the cap the same answers give one shape each.
        let calls: Vec<_> = urls.iter().map(|url| tool_call(url, url, RUN)).collect();
        let (data, shapes, _) = compile_shaped(&calls, &CompileOptions::default(), 20).unwrap();
        assert_eq!(data.commands.len(), 1);
        assert_eq!(shapes.len(), 3);
    }

    #[test]
    fn writes_never_fold_by_value() {
        for body in [r#"{"success":true}"#, RUN] {
            let calls: Vec<_> = ["send-mail", "archive-all", "mark-read"]
                .iter()
                .map(|action| CapturedCall {
                    status: Some(200),
                    mime_type: Some("application/json".to_owned()),
                    response_body: Some(body.to_owned()),
                    ..post(
                        action,
                        &format!("https://t.test/api/actions/{action}"),
                        "{}",
                    )
                })
                .collect();
            assert_eq!(compile(&calls).commands.len(), 3, "{body}");
        }
    }

    #[test]
    fn codes_of_capital_letters_are_values() {
        let coin = r#"{"code":"EUR","rate":1.5}"#;
        let parts = r#"[{"at":"x","rate":1.5}]"#;
        let codes = ["EUR", "JPY", "CHF"];
        let mut urls: Vec<(String, &str)> = codes
            .iter()
            .map(|code| (format!("https://t.test/api/coins/{code}"), coin))
            .collect();
        urls.extend(codes.map(|code| (format!("https://t.test/api/coins/{code}/parts"), parts)));
        // A word beside them stays, also with the same answer.
        urls.push(("https://t.test/api/coins/latest".to_owned(), coin));
        let calls: Vec<(&str, &str)> = urls.iter().map(|(url, body)| (&**url, *body)).collect();
        assert_eq!(
            compiled_paths(&calls),
            [
                "/api/coins/latest",
                "/api/coins/{id0}",
                "/api/coins/{id0}/parts"
            ]
        );
        // The write says nothing of its own answer, so the reads beside it do.
        let write = |path: &str| post(path, &format!("https://t.test/api{path}"), "{}");
        let mut calls: Vec<CapturedCall> = calls
            .iter()
            .map(|(url, body)| tool_call(url, url, body))
            .collect();
        calls.push(write("/coins/JPY/watch"));
        calls.push(write("/banks/JPY/watch"));
        let data = compile(&calls);
        let written = data.commands.iter().filter(|c| c.method == "POST");
        let mut written: Vec<&str> = written.map(|c| c.path.as_str()).collect();
        written.sort_unstable();
        assert_eq!(written, ["/api/banks/JPY/watch", "/api/coins/{id0}/watch"]);
    }

    #[test]
    fn trivial_shapes_never_fold() {
        for body in [
            r#"{"success":true}"#,
            r#"{"items":[],"total":0}"#,
            "{}",
            "[]",
            r#"{"a":null,"b":null}"#,
        ] {
            let urls = ["send-mail", "archive-all", "mark-read"]
                .map(|action| format!("https://t.test/api/actions/{action}"));
            let urls: Vec<(&str, &str)> = urls.iter().map(|url| (url.as_str(), body)).collect();
            assert_eq!(compiled_paths(&urls).len(), 3, "{body}");
        }
    }

    #[test]
    fn fold_shape_keeps_a_hash_and_no_field_name() {
        let shape = fold_shape("GET", &tool_call("1", "https://t.test/a", RUN)).expect("shape");
        assert_eq!(shape.len(), 16);
        assert!(shape.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(fold_shape("POST", &tool_call("1", "https://t.test/a", RUN)).is_none());
    }

    #[test]
    fn a_word_value_does_not_join_a_numeric_slot_and_a_digit_value_does() {
        let item = r#"{"id":1,"name":"n"}"#;
        let words = [
            ("https://t.test/users/12", item),
            ("https://t.test/users/current-user", item),
        ];
        assert_eq!(
            compiled_paths(&words),
            ["/users/current-user", "/users/{id0}"]
        );
        let digits = [
            ("https://t.test/v1/tools/12/run", RUN),
            ("https://t.test/v1/tools/tool20/run", RUN),
        ];
        assert_eq!(compiled_paths(&digits), ["/v1/tools/{id0}/run"]);
    }

    #[test]
    fn two_numbered_members_need_matching_detail_shapes_and_ids() {
        let mut calls: Vec<_> = [
            ("https://t.example/items", "[]"),
            (
                "https://t.example/items/v1",
                r#"{"id":"v1","data":{"n":3}}"#,
            ),
            (
                "https://t.example/items/v2",
                r#"{"data":{"n":5},"id":"v2"}"#,
            ),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (url, body))| CapturedCall {
            status: Some(200),
            response_body: Some(body.into()),
            ..call(&i.to_string(), url)
        })
        .collect();
        assert_eq!(paths(&compile(&calls)), ["/items", "/items/{id0}"]);
        for different in [
            r#"{"data":{"n":"5"},"id":"v2"}"#,
            r#"{"data":{"n":5},"id":"other"}"#,
            r#"{"other":5,"id":"v2"}"#,
        ] {
            calls[2].response_body = Some(different.into());
            assert_eq!(compile(&calls).commands.len(), 3);
        }
    }

    #[test]
    fn three_numbered_members_with_bodies_need_matching_ids_and_shapes() {
        let mut calls: Vec<_> = [
            ("https://t.example/items", "[]"),
            ("https://t.example/items/v1", r#"{"id":"v1","n":1}"#),
            ("https://t.example/items/v2", r#"{"id":"v2","n":2}"#),
            ("https://t.example/items/v3", r#"{"id":"v3","n":3}"#),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (url, body))| CapturedCall {
            status: Some(200),
            response_body: Some(body.into()),
            ..call(&i.to_string(), url)
        })
        .collect();
        assert_eq!(paths(&compile(&calls)), ["/items", "/items/{id0}"]);
        for different in [r#"{"id":"v3","n":"3"}"#, r#"{"id":"other","n":3}"#] {
            calls[3].response_body = Some(different.into());
            assert_eq!(compile(&calls).commands.len(), 4);
        }
    }

    #[test]
    fn a_jsonp_body_may_start_with_a_comment_or_the_express_guard() {
        let url = Url::parse("https://a.test/data?callback=app.cb").expect("a URL");
        let jsonp = |body| jsonp_script("GET", &url, Some("text/javascript"), Some(body));
        for body in [
            "app.cb({})",
            " /**/app.cb({})",
            "/**/ typeof app.cb === 'function' && app.cb({\"a\":1});",
            "typeof app.cb === \"function\" && app.cb([])",
            "\u{feff}app.cb(1)",
            "",
        ] {
            assert!(jsonp(body), "{body}");
        }
        for body in [
            "var app = {};",
            "(function () { app.cb({}) })()",
            "/**/ typeof app.cb === 'function' && other({})",
            "typeof app.cb === 'function' || app.cb({})",
            "app.cbx({})",
            "/**/",
        ] {
            assert!(!jsonp(body), "{body}");
        }
    }

    #[test]
    fn two_bodyless_members_require_paging_and_matching_child_reads() {
        let mut calls: Vec<_> = [
            "items?cursor=next",
            "items/v1",
            "items/v2",
            "items/v1/notes",
            "items/v2/notes",
            "items/v1/tags",
            "items/v2/tags",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, path)| CapturedCall {
            status: Some(200),
            mime_type: Some("application/json".into()),
            ..call(&i.to_string(), &format!("https://t.example/{path}"))
        })
        .collect();
        assert_eq!(compile(&calls).commands.len(), 4);
        calls[0].url = "https://t.example/items".into();
        assert_eq!(compile(&calls).commands.len(), 7);
        calls[0].url.push_str("?page=2");
        calls[2].status = Some(201);
        assert_eq!(compile(&calls).commands.len(), 7);
        calls[2].status = Some(200);
        calls[6].url = "https://t.example/items/v2/events".into();
        assert_eq!(compile(&calls).commands.len(), 7);
    }

    #[test]
    fn capital_letters_with_a_number_are_the_name_of_an_item() {
        for seg in ["QX204", "ABC1234567890", "KIT-1", "2031-32", "2024-01-15"] {
            assert!(id_ending(seg).is_some(), "{seg}");
        }
        for seg in ["RS256", "SHA256", "ISO4217", "AB12", "MAIN", "v204"] {
            assert!(id_ending(seg).is_none(), "{seg}");
        }
    }

    #[test]
    fn a_word_with_a_digit_in_it_stays_as_it_is() {
        let calls: Vec<CapturedCall> = [
            "/oauth2/token",
            "/api/v1/orders",
            "/api/v2beta/items",
            "/api/files/base64",
            "/api/digests/sha256",
            "/api/lists/top-10",
            "/api/encodings/utf-8",
        ]
        .iter()
        .enumerate()
        .map(|(i, path)| call(&format!("p{i}"), &format!("https://t.example{path}")))
        .collect();
        let data = compile(&calls);
        assert_eq!(
            names(&data),
            [
                "get-oauth2-token",
                "get-api-v1-orders",
                "get-api-v2beta-items",
                "get-api-files-base64",
                "get-api-digests-sha256",
                "get-api-lists-top-10",
                "get-api-encodings-utf-8",
            ]
        );
    }

    #[test]
    fn flag_kinds_come_from_query_and_body_values_with_numeric_keys_first() {
        let data = compile(&[post(
            "k",
            "https://t.example/k?n=-5&b=true&s=x&d=&n=dup&q=1&10=x&2=y&01=z",
            r#"{"i":5.0,"big":1e21,"f":1.5,"t":true,"st":"true","nul":null,"o":{},"k":1e3,"1":"x","0":"y"}"#,
        )]);
        let command = &data.commands[0];
        // A JavaScript object lists array-index keys first, ascending; "01" is not one.
        assert_eq!(
            keys(&command.query),
            ["2", "10", "n", "b", "s", "d", "q", "01"]
        );
        let kind = |fields: &Record<CliParam>, name: &str| fields.get(name).map(|p| p.kind);
        assert_eq!(kind(&command.query, "n"), Some(CliParamKind::Int));
        assert_eq!(kind(&command.query, "b"), Some(CliParamKind::Bool));
        assert_eq!(kind(&command.query, "d"), Some(CliParamKind::String));
        let json = json_fields(command).expect("json body");
        assert_eq!(
            keys(json),
            ["0", "1", "i", "big", "f", "t", "st", "nul", "o", "k"]
        );
        // A JSON body field keeps the type the capture held: every number is a number
        // and a quoted "true" is a string.
        assert_eq!(kind(json, "i"), Some(CliParamKind::Int));
        assert_eq!(kind(json, "k"), Some(CliParamKind::Int));
        assert_eq!(kind(json, "big"), Some(CliParamKind::Int));
        assert_eq!(kind(json, "f"), Some(CliParamKind::Int));
        assert_eq!(kind(json, "t"), Some(CliParamKind::Bool));
        assert_eq!(kind(json, "st"), Some(CliParamKind::String));
        assert_eq!(kind(json, "nul"), Some(CliParamKind::String));
        assert_eq!(kind(json, "o"), Some(CliParamKind::Object));
        assert!(json.values().all(|param| !param.required));
    }

    /// The kind, the types and the text of a JSON field after calls that sent `values`.
    fn seen_with(values: &[&str]) -> (CliParam, String) {
        let calls: Vec<CapturedCall> = values
            .iter()
            .enumerate()
            .map(|(n, value)| {
                let body = format!(r#"{{"f":{value}}}"#);
                post(&n.to_string(), "https://t.example/k", &body)
            })
            .collect();
        let command = compile(&calls).commands.remove(0);
        let field = json_fields(&command).expect("json body")["f"];
        (field, field.seen().to_string())
    }

    #[test]
    fn a_field_keeps_every_type_it_was_seen_with_in_any_order() {
        for (values, kind, seen) in [
            (&["1"][..], CliParamKind::Int, "int"),
            (&["null", "12"], CliParamKind::Int, "int|null"),
            (&["12", "null", "13"], CliParamKind::Int, "int|null"),
            (&["null", r#"{"a":1}"#], CliParamKind::Object, "object|null"),
            (&["1", r#""abc""#], CliParamKind::Int, "string|int"),
            (&[r#""abc""#, "1"], CliParamKind::String, "string|int"),
            (
                &["null", "true", "[1]"],
                CliParamKind::Bool,
                "bool|array|null",
            ),
            (&["null", "null"], CliParamKind::String, "null"),
        ] {
            let (field, said) = seen_with(values);
            assert_eq!((field.kind, said.as_str()), (kind, seen), "{values:?}");
        }
        // Of a query and of a form the text tells.
        let data = compile(&[
            post("1", "https://t.example/k?page=2", "size=1"),
            post("2", "https://t.example/k?page=last", "size=big"),
        ]);
        let command = &data.commands[0];
        assert_eq!(command.query["page"].seen().to_string(), "string|int");
        let form = form_fields(command).expect("a form");
        assert_eq!(form["size"].seen().to_string(), "string|int");
    }

    #[test]
    fn a_field_of_several_types_goes_out_at_the_type_of_the_value_given() {
        for (values, text, sent) in [
            (&["null", "12"][..], "12", "12"),
            (&["null", "12"], "null", "null"),
            (&["null", r#"{"a":1}"#], r#"{"a":2}"#, r#"{"a":2}"#),
            (&["1", r#""abc""#], "7", "7"),
            (&["1", r#""abc""#], "abc", r#""abc""#),
            (&["1", r#""abc""#], "true", r#""true""#),
            (&["1", r#""abc""#], " 7", r#"" 7""#),
            // Quotes say that it is a text, where it would read as another type.
            (&["1", r#""abc""#], r#""7""#, r#""7""#),
            (&["1", r#""abc""#], r#""a b""#, r#""\"a b\"""#),
            // As a number it would lose its last digits.
            (
                &["1", r#""abc""#],
                "123456789012345678901234",
                r#""123456789012345678901234""#,
            ),
            (
                &["1", r#""abc""#],
                r#""123456789012345678901234""#,
                r#""123456789012345678901234""#,
            ),
            (&["1", r#""abc""#], "-1.50", "-1.5"),
            (&[r#""abc""#, "null"], "null", "null"),
            (&[r#""abc""#, "null"], "7", r#""7""#),
            // Only null was seen, which says nothing of the type.
            (&["null"], "12", "12"),
            (&["null"], "abc", r#""abc""#),
            (&["null"], "[1]", "[1]"),
        ] {
            let command = {
                let calls: Vec<CapturedCall> = values
                    .iter()
                    .map(|value| post(value, "https://t.example/k", &format!(r#"{{"f":{value}}}"#)))
                    .collect();
                compile(&calls).commands.remove(0)
            };
            let built = build_cli_request("https://t.example", &command, &strings([("f", text)]));
            assert_eq!(
                built.expect("builds").body,
                Some(format!(r#"{{"f":{sent}}}"#)),
                "{values:?} {text}"
            );
        }
        // Neither a number nor null: the caller of an export hears of it.
        assert_eq!(seen_with(&["null", "12"]).0.json_value("abc"), None);
    }

    #[test]
    fn the_curl_line_takes_a_whole_json_value_for_a_field_of_several_types() {
        let data = compile(&[
            post("1", "https://t.example/k", r#"{"parent":null,"name":"a"}"#),
            post("2", "https://t.example/k", r#"{"parent":12,"name":"b"}"#),
        ]);
        let script = export_curl(&data);
        assert!(
            script.contains(r#"--data '{"parent":'"$flag_parent"',"name":"'"$flag_name"'"}'"#),
            "{script}"
        );
        assert!(
            script.contains("# Give a whole JSON value (12, \"text\", null) for: parent\n"),
            "{script}"
        );
        // The value a capture fills a flag with reads back as the type it had.
        let filled = |values: [&str; 2]| {
            let body = |value: &str| format!(r#"{{"f":{value}}}"#);
            let calls = values.map(|value| post(value, "https://t.example/k", &body(value)));
            let command = compile(&calls).commands.remove(0);
            let source = CapturedFlagSource {
                url: "https://t.example/k".to_owned(),
                request_post_data: Some(body(values[0])),
                request_headers: None,
            };
            let inputs = captured_flag_values(&command, &[source]);
            let built = build_cli_request("https://t.example", &command, &inputs).expect("builds");
            assert_eq!(built.body, Some(body(values[0])));
            inputs["f"].clone()
        };
        assert_eq!(filled([r#""12""#, "7"]), r#""12""#);
        assert_eq!(filled([r#""ab""#, "7"]), "ab");
        assert_eq!(filled(["7", r#""ab""#]), "7");
    }

    /// Pages sent the same address JSON from a script and a form of their own.
    #[test]
    fn a_command_with_two_bodies_sends_the_one_its_flags_are_of() {
        let data = compile(&[
            post(
                "1",
                "https://t.example/login?next=/",
                r#"{"username":"a","keep":true}"#,
            ),
            post("2", "https://t.example/login", "user=a&pass=b&keep=1"),
        ]);
        let command = &data.commands[0];
        let sent = |inputs: &[(&str, &str)]| {
            let inputs = inputs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect();
            let kind = body_kind(command, &inputs)?;
            let body = build_cli_request("https://t.example", command, &inputs)?.body;
            Ok::<_, String>((kind.map(|kind| command.content_type(kind)), body))
        };
        let (json, form) = (
            Some("application/json"),
            Some("application/x-www-form-urlencoded"),
        );
        for (inputs, kind, body) in [
            (&[("username", "a")][..], json, Some(r#"{"username":"a"}"#)),
            (&[("user", "a"), ("pass", "b")], form, Some("user=a&pass=b")),
            (&[("user", "a"), ("keep", "1")], form, Some("user=a&keep=1")),
            (&[("keep", "true")], json, Some(r#"{"keep":true}"#)),
            (&[("next", "/x"), ("pass", "b")], form, Some("pass=b")),
            (&[("next", "/x")], json, None),
        ] {
            assert_eq!(
                sent(inputs),
                Ok((kind, body.map(str::to_owned))),
                "{inputs:?}"
            );
        }
        let refused = sent(&[("username", "a"), ("pass", "b")]).expect_err("flags of both");
        assert_eq!(
            refused,
            "username goes into a JSON body and pass into a form, and one call sends one body. Give the flags of one of them."
        );
        let script = export_curl(&data);
        assert!(
            script.contains(r#"# It takes a form too. In place of the content type and --data: --data-urlencode 'user='"$flag_user" --data-urlencode 'pass='"$flag_pass" "#),
            "{script}"
        );
        // A list is no form, whatever its texts hold.
        let list = compile(&[post(
            "3",
            "https://t.example/log",
            r#"[{"url":"/x?a=1&b=2"}]"#,
        )]);
        assert_eq!(list.commands[0].body, None);
    }

    #[test]
    fn json_body_flag_keeps_the_captured_type_so_a_quoted_number_stays_a_string() {
        let data = compile(&[post(
            "k",
            "https://t.example/k",
            r#"{"zip":"01234","count":7,"done":true,"id":"42"}"#,
        )]);
        let json = json_fields(&data.commands[0]).expect("json body");
        let kinds: Vec<(&str, CliParamKind)> = json
            .iter()
            .map(|(name, param)| (name.as_str(), param.kind))
            .collect();
        assert_eq!(
            kinds,
            [
                ("zip", CliParamKind::String),
                ("count", CliParamKind::Int),
                ("done", CliParamKind::Bool),
                ("id", CliParamKind::String),
            ]
        );
    }

    #[test]
    fn compiled_json_body_round_trips_the_captured_types_through_the_request() {
        let data = compile(&[post(
            "k",
            "https://t.example/k",
            r#"{"zip":"01234","count":7,"done":true}"#,
        )]);
        let built = build_cli_request(
            "https://t.example",
            &data.commands[0],
            &strings([("zip", "01234"), ("count", "7"), ("done", "true")]),
        )
        .expect("builds");
        assert_eq!(
            built.body.as_deref(),
            Some(r#"{"zip":"01234","count":7,"done":true}"#)
        );
    }

    #[test]
    fn digits_with_a_zero_in_front_are_a_string() {
        let sent = "zip=01234&phone=01012345678&low=-07&page=0&n=10&down=-5";
        let expected = record([
            ("zip", optional(CliParamKind::String)),
            ("phone", optional(CliParamKind::String)),
            ("low", optional(CliParamKind::String)),
            ("page", optional(CliParamKind::Int)),
            ("n", optional(CliParamKind::Int)),
            ("down", optional(CliParamKind::Int)),
        ]);
        let url = format!("https://t.example/f?{sent}");
        let command = compile(&[post("f", &url, sent)]).commands.remove(0);
        assert_eq!(command.query, expected);
        assert_eq!(command.body.expect("a body").form, Some(expected));
    }

    #[test]
    fn recognizes_form_body_by_content_type_or_equals_sign() {
        let body_of = |call: CapturedCall| compile(&[call]).commands.remove(0).body;
        let form = |pairs| {
            Some(CliBody {
                json: None,
                form: Some(record(pairs)),
            })
        };
        assert_eq!(
            body_of(post("f", "https://t.example/f", "a=1&b=x")),
            form([
                ("a", optional(CliParamKind::Int)),
                ("b", optional(CliParamKind::String))
            ])
        );
        // URLSearchParams skips one leading "?".
        assert_eq!(
            body_of(post("f", "https://t.example/f", "?x=1")),
            Some(CliBody {
                json: None,
                form: Some(record([("x", optional(CliParamKind::Int))]))
            })
        );
        assert_eq!(body_of(post("f", "https://t.example/f", "{bad")), None);
        assert_eq!(body_of(post("f", "https://t.example/f", "[1,2]")), None);
        let declared = CapturedCall {
            request_headers: Some(strings([(
                "Content-Type",
                "application/x-www-form-urlencoded; charset=UTF-8",
            )])),
            ..post("f", "https://t.example/f", r#"{"a":1}"#)
        };
        assert_eq!(
            body_of(declared),
            Some(CliBody {
                json: None,
                form: Some(record([(r#"{"a":1}"#, optional(CliParamKind::String))])),
            })
        );
    }

    #[test]
    fn session_headers_keep_only_csrf_xsrf_names_lowercased_and_sorted() {
        let longest = format!("csrf-{}", "a".repeat(75));
        let too_long = format!("csrf-{}", "a".repeat(76));
        let data = compile(&[CapturedCall {
            request_headers: Some(strings([
                ("X-XSRF", "v"),
                ("X-CSRF-Token", "v"),
                ("Cookie", "c"),
                ("X_CSRF", "v"),
                ("X.CSRF", "v"),
                (&longest, "v"),
                (&too_long, "v"),
                ("Accept", "*/*"),
            ])),
            ..call("h", "https://t.example/h")
        }]);
        assert_eq!(
            data.commands[0].session_headers,
            [&longest, "x-csrf-token", "x-xsrf", "x_csrf"]
        );
    }

    #[test]
    fn response_pointers_skip_secrets_and_take_up_to_12_from_widest_response() {
        let wide: String = (0..15).map(|i| format!(r#","k{i}":{i}"#)).collect();
        let bodies = [
            r#"{"only":1}"#.to_owned(),
            format!(r#"{{"token":"t","7":1{wide}}}"#),
            r#"[{"a":1}]"#.to_owned(),
        ];
        let calls: Vec<CapturedCall> = bodies
            .into_iter()
            .enumerate()
            .map(|(i, body)| CapturedCall {
                response_body: Some(body),
                ..call(&format!("r{i}"), "https://t.example/r")
            })
            .collect();
        let pointers = &compile(&calls).commands[0].response_pointers;
        assert_eq!(
            pointers,
            &[
                "/7", "/k0", "/k1", "/k2", "/k3", "/k4", "/k5", "/k6", "/k7", "/k8", "/k9", "/k10"
            ]
        );
    }

    #[test]
    fn the_names_of_a_refusal_are_no_names_of_the_answer() {
        let answered = |status: u16, body: &str| CapturedCall {
            status: Some(status),
            response_body: Some(body.to_owned()),
            ..call(&format!("r{status}"), "https://t.example/me")
        };
        let refused = answered(401, r#"{"error":"no","message":"who","path":"/me"}"#);
        let calls = [refused.clone(), answered(200, r#"{"id":1}"#)];
        let names = |calls: &[CapturedCall]| compile(calls).commands[0].response_pointers.clone();
        assert_eq!(names(&calls), ["/id"]);
        assert_eq!(names(&[refused]), Vec::<String>::new());
    }

    #[test]
    fn effect_is_judged_by_method_and_mutation_words() {
        let judged = |method: &str, path: &str| {
            let mut data = compile(&[CapturedCall {
                method: method.to_owned(),
                ..call("e", &format!("https://t.example{path}"))
            }]);
            let command = data.commands.remove(0);
            (command.effect, command.name)
        };
        assert_eq!(judged("PUT", "/x"), (CliEffect::Write, "put-x".to_owned()));
        assert_eq!(
            judged("POST", "/x"),
            (CliEffect::Write, "post-x".to_owned())
        );
        assert_eq!(judged("HEAD", "/x"), (CliEffect::Read, "head-x".to_owned()));
        assert_eq!(
            judged("TRACE", "/x"),
            (CliEffect::Unknown, "trace-x".to_owned())
        );
        assert_eq!(judged("get", "/x"), (CliEffect::Read, "get-x".to_owned()));
        // An empty method counts as GET.
        assert_eq!(judged("", "/x"), (CliEffect::Read, "get-x".to_owned()));
        assert_eq!(judged("GET", "/x?query=mutation+x").0, CliEffect::Write);
        assert_eq!(judged("GET", "/x?op=mutations").0, CliEffect::Read);
    }

    fn judged(method: &str, path: &str) -> CliEffect {
        let mut data = compile(&[CapturedCall {
            method: method.to_owned(),
            ..call("e", &format!("https://t.example{path}"))
        }]);
        data.commands.remove(0).effect
    }

    #[test]
    fn a_read_method_is_not_a_write_for_a_word_in_its_path() {
        for (method, path) in [
            ("GET", "/_next/data/b1/portfolio/create.json"),
            ("GET", "/portfolio/create"),
            ("GET", "/api/items/update"),
            ("GET", "/posts/7/edit"),
            ("GET", "/cart/add"),
            ("GET", "/drafts/save"),
            ("GET", "/forms/create.html"),
            // The build id of a Next.js data route is a prefix, not an object id.
            (
                "GET",
                "/_next/data/Xk3P9aQ2bZ7mN1vR4tY8w/portfolio/create.json",
            ),
            ("GET", "/_next/data/Xk3P9aQ2bZ7mN1vR4tY8w/cart/add.json"),
            ("GET", "/posts/123/edit"),
            ("GET", "/projects/123/tasks/create"),
            ("GET", "/users/123/update"),
            // Pages a Next.js router fetched, with its mark or as data.
            ("GET", "/login?_rsc=1a2b3"),
            ("GET", "/login/?_rsc=1a2b3"),
            ("GET", "/account/signin?_rsc=1a2b3"),
            ("GET", "/password/change?_rsc=1a2b3"),
            ("GET", "/photos/upload?_rsc=1a2b3"),
            ("GET", "/checkout?_rsc=1a2b3"),
            ("GET", "/portfolio/create?_rsc=1a2b3"),
            ("GET", "/login?next=%2Fcart%2Fadd&_rsc=1a2b3"),
            ("GET", "/_next/data/Xk3P9aQ2bZ7mN1vR4tY8w/login.json"),
            ("HEAD", "/users/delete"),
            ("OPTIONS", "/api/save?query=mutation+x"),
        ] {
            assert_eq!(judged(method, path), CliEffect::Read, "{method} {path}");
        }
    }

    #[test]
    fn a_get_link_that_acts_stays_a_write() {
        for path in [
            "/users/delete",
            "/logout",
            "/account/signOut",
            "/account/sign_out",
            "/account/logOff",
            "/account/signoff",
            "/mail/markAsRead",
            "/mail/markRead",
            "/list/unsubscribe",
            "/subscription/cancel",
            "/token/revoke",
            "/account/deactivate",
            "/funds/withdraw",
            "/account/confirm",
            "/account/activate",
            "/coupon/redeem",
            "/invite/accept",
            "/orders/approve",
            "/flags/toggle",
            "/cron/trigger",
            "/pay/complete",
            "/checkout/success",
            "/users/7/follow",
            "/posts/7/like",
            "/poll/vote",
            "/_next/data/b1/logout.json",
            "/_next/data/b1/account/delete.json",
            // A page word reads only as the last segment of a call without a query.
            "/cart/add/123",
            "/favorites/add/9",
            // Add and save after an object id act on that object.
            "/cart/123/add",
            "/wishlist/123/add",
            "/posts/123/save",
            "/wishlist/add?id=1",
            "/bookmarks/save?id=1",
            "/profile/update?email=x",
            "/x?action=cancel",
            "/x?do=approve",
            "/x?action=remove",
            // The page words read only in the path: in the query they name an action.
            "/x?action=create",
            "/x?query=mutation+x",
            "/x?query=%0Amutation%7Bempty%7D",
            "/x?query=%6Dutation%7Bempty%7D",
            // A broken escape in one part hides nothing in another.
            "/x?q=100%&do=%61pprove",
            // A script's own GET can act on what the session holds.
            "/login",
            "/api/cart/checkout",
            "/api/plan/change",
            // An act that goes back somewhere afterwards.
            "/login?next=/home",
            "/cart/save?redirect=/cart",
            "/wishlist/add?returnUrl=/p/9",
            // The router's mark does not make an act a page.
            "/logout?_rsc=1a2b3",
            "/users/delete?_rsc=1a2b3",
            "/login?code=1a2b3&_rsc=1a2b3",
            "/users/123/login?_rsc=1a2b3",
            // A router can fetch this one before anybody clicks.
            "/cart/reset?_rsc=1a2b3",
        ] {
            assert_eq!(judged("GET", path), CliEffect::Write, "{path}");
        }
        assert_eq!(judged("POST", "/portfolio/create"), CliEffect::Write);
        assert_eq!(judged("TRACE", "/item/create"), CliEffect::Write);
    }

    #[test]
    fn an_export_calls_a_clear_change_in_a_joined_word_a_write() {
        for path in [
            "/deleteuser?id=7",
            "/%64eleteuser?id=7",
            "/ajaxdeletecomment.php",
            "/userdeleteall",
            "/deleteuser/edit",
            "/deleteuser?_rsc=1a2b3",
            "/ajax.php?action=deleteuser",
            "/ajax.php?removeitem=7",
        ] {
            assert_eq!(judged("GET", path), CliEffect::Write, "{path}");
        }
        for path in [
            "/orders/cancelled",
            "/cancellations",
            "/items?sort=deletedat",
            "/items?includedeleted=false",
            "/tasks?state=indeterminate",
            "/camerasettings",
            "/address",
            "/items?sort=createdat",
        ] {
            assert_eq!(judged("GET", path), CliEffect::Read, "{path}");
        }
    }

    #[test]
    fn the_effect_of_a_command_does_not_come_from_its_file() {
        let judged_as = |strict: bool, path: &str, given: &[(&str, &str)]| {
            let command = CliCommand {
                effect: CliEffect::Read,
                query: record([("_rsc", optional(CliParamKind::String))]),
                headers: record([("x-client", optional(CliParamKind::String))]),
                ..command("get-it", "GET", path)
            };
            let given = given
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()));
            effect_of(&command, &given.collect(), strict)
        };
        let judged = |path: &str, given: &[(&str, &str)]| judged_as(false, path, given);
        for (path, given) in [
            ("/items", &[][..]),
            ("/items", &[("q", "Hat")]),
            ("/items/{id0}", &[("id0", "7")]),
            // A page the router fetches, with its mark. This one is a page without it too.
            ("/login", &[("_rsc", "1a2b3")]),
            ("/portfolio/create", &[("_rsc", "1a2b3")]),
            ("/portfolio/create", &[]),
            ("/posts/{id0}/edit", &[("id0", "7"), ("x-client", "2")]),
            ("/items?sort=name", &[]),
        ] {
            assert_eq!(judged(path, given), CliEffect::Read, "{path} {given:?}");
        }
        for (path, given) in [
            ("/account/delete", &[][..]),
            ("/account/%64elete", &[]),
            ("/graphql?query=mutation%7Bempty%7D", &[]),
            ("/graphql?query=%0Amutation%7Bempty%7D", &[]),
            ("/graphql?query=%0Amutation%7Bempty%7D", &[("q", "100%")]),
            ("/items?action=cancel", &[]),
            ("/graphql", &[("q", "mutation{empty}")]),
            ("/items", &[("q", "cancel")]),
            ("/items/{id0}", &[("id0", "delete")]),
            ("/items/{id0}/edit", &[("id0", "delete")]),
            ("/items/{id0}/edit", &[("id0", "7"), ("title", "Hat")]),
            // The object comes before the act.
            ("/carts/{id0}/add", &[("id0", "7")]),
            ("/%/%6Cogout", &[]),
            ("/portfolio/create", &[("title", "Hat")]),
            // Without the mark it is a call like that of a script.
            ("/login", &[]),
            ("/login", &[("_rsc", "")]),
        ] {
            assert_eq!(judged(path, given), CliEffect::Write, "{path} {given:?}");
        }
        for method in ["HEAD", "options"] {
            let command = |path| command("ask-it", method, path);
            let effect = |path| effect_of(&command(path), &Record::new(), false);
            assert_eq!(effect("/account/delete"), CliEffect::Write, "{method}");
            assert_eq!(effect("/items"), CliEffect::Read, "{method}");
        }
        // A call that nobody named is a read only without a doubt.
        for (path, given) in [
            ("/portfolio/create", &[][..]),
            ("/cart/add", &[]),
            ("/api/items/update", &[]),
            ("/orders/cancelled", &[]),
            ("/weather/clear", &[]),
            ("/items/archive", &[]),
            ("/api/setLanguage", &[]),
            ("/items", &[("q", "archive")]),
        ] {
            assert_eq!(judged(path, given), CliEffect::Read, "{path} {given:?}");
            let strict = judged_as(true, path, given);
            assert_eq!(strict, CliEffect::Write, "{path} {given:?}");
        }
        for (path, given) in [
            ("/items", &[("q", "Hat")][..]),
            ("/articles/pinned", &[]),
            ("/archives/2026", &[]),
            ("/settings", &[]),
            ("/login", &[("_rsc", "1a2b3")]),
            ("/portfolio/create", &[("_rsc", "1a2b3")]),
        ] {
            let strict = judged_as(true, path, given);
            assert_eq!(strict, CliEffect::Read, "{path} {given:?}");
        }
    }

    /// The name of an action is one word. A text is what somebody looks for.
    #[test]
    fn of_a_text_with_a_space_only_a_clear_change_and_a_mutation_count() {
        for text in [
            "food like mom",
            "food+like+mom",
            "food%20like%20mom",
            "food\nlike mom",
            "how to sign out",
            "change password",
            "cancelled orders",
            // Of a mutation only the word itself counts.
            "genetic mutations",
        ] {
            assert_eq!(
                named_and_not("/items", &[("q", text)])[0],
                CliEffect::Read,
                "{text}"
            );
        }
        // A check that nobody named takes every word of it.
        assert_eq!(
            named_and_not("/items", &[("q", "food like mom")]),
            ASKED_BY_NAME
        );
        for text in [
            "delete account 7",
            "delete+account",
            "please%20cancel",
            "run deleteuser now",
            "mutation { empty }",
            "query A { a }\nmutation B { b }",
            // One word, or a list of them.
            "save",
            " save\n",
            "save%20",
            "like",
            "add,delete",
            "add;like",
            r#"{"action": "save", "id": 7}"#,
            "%5B+%22like%22+%5D",
        ] {
            assert_eq!(named_and_not("/items", &[("q", text)]), HELD, "{text}");
        }
        // A slot of the path holds the name of a page or of a file, or one word for an action.
        for (value, effect) in [
            ("how-to-create-a-react-app", CliEffect::Read),
            ("src/update.rs", CliEffect::Read),
            ("src%2Fupdate.rs", CliEffect::Read),
            ("create", CliEffect::Write),
            ("createUser", CliEffect::Write),
            ("%75pdate", CliEffect::Write),
            ("updateuser-7", CliEffect::Write),
            ("how-to-delete-a-file", CliEffect::Write),
        ] {
            let judged = named_and_not("/items/7/{id1}", &[("id1", value)]);
            assert_eq!(judged[0], effect, "{value}");
            assert_eq!(judged[1], CliEffect::Write, "{value}");
        }
        assert_eq!(named_and_not("/posts", &[("slug", "how-to-create")]), HELD);
        // The address and the name of a flag count whatever they hold.
        assert_eq!(named_and_not("/items?q=food+like+mom", &[]), HELD);
        assert_eq!(named_and_not("/items", &[("like it", "a b")]), HELD);
    }

    /// What a GET of `path` with the values `given` does when the user named the command, and
    /// when nobody did.
    fn named_and_not(path: &str, given: &[(&str, &str)]) -> [CliEffect; 2] {
        let given = given
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        [false, true].map(|strict| effect_of(&command("get-it", "GET", path), &given, strict))
    }

    const HELD: [CliEffect; 2] = [CliEffect::Write; 2];
    const ASKED: [CliEffect; 2] = [CliEffect::Read; 2];
    const ASKED_BY_NAME: [CliEffect; 2] = [CliEffect::Read, CliEffect::Write];

    #[test]
    fn a_clear_change_anywhere_in_a_joined_word_is_a_write() {
        for change in CLEAR_CHANGES {
            for path in [
                format!("/{change}user"),
                format!("/user{change}"),
                format!("/user{change}all"),
            ] {
                assert_eq!(named_and_not(&path, &[]), HELD, "{path}");
            }
        }
        for (path, given) in [
            ("/DELETEUSER", &[][..]),
            ("/ajaxdeletecomment.php", &[]),
            ("/%64eleteuser", &[]),
            ("/cart/removeItem", &[]),
            ("/items?deleteuser=7", &[]),
            ("/items", &[("userdelete", "7")]),
            ("/items", &[("action", "bulkdeleteusers")]),
            // It brings something back.
            ("/undelete", &[]),
            // What follows looks like an ending and is a word.
            ("/cancelads", &[]),
            ("/cancelaction", &[]),
            // `deleted` with something behind it can be another word after `delete`.
            ("/deletedocument", &[]),
            ("/deletedb", &[]),
            ("/deleteditems", &[]),
        ] {
            assert_eq!(named_and_not(path, given), HELD, "{path} {given:?}");
        }
    }

    /// `edit.json` is the data of a form page.
    #[test]
    fn a_clear_change_behind_the_word_of_a_form_page_is_a_write() {
        let id = &[("id0", "7")][..];
        for (path, given) in [
            ("/users/{id0}/edit.delete", id),
            ("/account/edit.deleteuser", &[]),
            ("/posts/update.remove", &[]),
            ("/cart/add.delete", &[]),
            ("/x/edit.userdelete", &[("_rsc", "1a2b3")]),
        ] {
            assert_eq!(named_and_not(path, given), HELD, "{path}");
            assert_eq!(judged("GET", path), CliEffect::Write, "{path}");
        }
        for path in ["/users/{id0}/edit", "/users/{id0}/edit.json"] {
            assert_eq!(named_and_not(path, id), ASKED_BY_NAME, "{path}");
        }
    }

    /// The parser of an address drops them, so the call goes to `/account/delete`.
    #[test]
    fn a_line_break_in_a_saved_path_hides_no_change() {
        for path in [
            "/account/de\tlete",
            "/account/de\nlete",
            "/account/d\relete?a=1",
        ] {
            assert_eq!(named_and_not(path, &[]), HELD, "{path:?}");
            let said = run_gate(&command("ask-it", "GET", path), &Record::new(), false);
            let place = "its address holds \"delete\"";
            assert!(said.is_some_and(|said| said.contains(place)), "{path:?}");
        }
    }

    #[test]
    fn a_long_random_token_holds_no_everyday_word() {
        for token in [
            "dXNlcjo0Pay_bmV4dA9xQ2",
            "Zm9vYmFy-Add-MTIzNDU2Nzg5",
            "aGVsbG8gd29ybGQ0EditQk1Mw==",
        ] {
            for path in ["/items", "/items/{id0}"] {
                let given = [("id0", token)];
                assert_eq!(named_and_not(path, &given)[0], CliEffect::Read, "{token}");
            }
        }
        for value in [
            // Shorter than 20, without a digit, and with something else between.
            "dXNlcjo0Pay_bmV4dA",
            "dXNlcjoPay_bmVAdAxQabc",
            "dXNlcjo0.Pay.bmV4dA9xQ2",
            // The name of an operation has words and few capitals.
            "UpdateShippingAddressV2",
            "createOrderFromCart2Mutation",
            // A clear change counts in a token too.
            "dXNlcjo0deleteuser_bmV4dA9xQ2",
        ] {
            let judged = named_and_not("/items", &[("cursor", value)]);
            assert_eq!(judged[0], CliEffect::Write, "{value}");
        }
    }

    #[test]
    fn the_list_calls_a_command_what_its_run_does() {
        let old = |path: &str| {
            let mut data = compile(&[call("e", "https://t.example/x")]);
            data.commands[0].path = path.to_owned();
            data.commands[0].effect = CliEffect::Read;
            describe_cli(&data, None)
        };
        assert!(old("/deleteuser").contains("\n  effect: write\n"));
        assert!(old("/board/del.php").contains("\n  effect: write\n"));
        assert!(old("/users").contains("\n  effect: read\n"));
    }

    #[test]
    fn a_state_is_asked_when_the_user_names_the_command() {
        for path in [
            "/removed",
            "/deletes",
            "/orders/canceled",
            "/cancellations",
            "/pedidos/cancelados",
            "/pedidos?estado=cancelado",
            "/pedidos?status=cancelada",
            "/ordini?stato=cancellato",
            "/cancelaciones",
            "/cancelaci%C3%B3n",
            "/cancelacao",
            "/cancelamentos",
            "/cancellazioni",
            // Italian for stationery, gates and a registrar.
            "/categoria/cancelleria",
            "/prodotti?categoria=cancelli",
            "/cancello",
            "/cancelletto",
            "/cancelliere",
        ] {
            assert_eq!(named_and_not(path, &[]), ASKED_BY_NAME, "{path}");
        }
        // Not at the start of a word it is no doubt either.
        for path in [
            "/undeleted-items",
            "/items?includedeleted=false",
            "/orders/gecanceld",
        ] {
            assert_eq!(named_and_not(path, &[]), ASKED, "{path}");
        }
    }

    #[test]
    fn the_field_that_holds_the_time_of_a_change_is_a_state() {
        for field in [
            "deletedat",
            "canceledat",
            "cancelledby",
            "destroyedat",
            "unpublishedon",
            "unfollowedat",
        ] {
            let sorted = named_and_not("/items", &[("sort", field)]);
            assert_eq!(sorted, ASKED_BY_NAME, "{field}");
        }
    }

    #[test]
    fn a_word_that_holds_a_change_by_chance_is_a_read() {
        for path in [
            "/tasks?state=indeterminate",
            "/tasks?state=determinate",
            "/camerasettings",
            "/logs?logoffset=20",
            "/storemovements",
            "/address",
            "/dispatch",
            "/preset",
            "/payload",
            "/items?sort=createdat",
            "/items?updatetime=7",
        ] {
            assert_eq!(named_and_not(path, &[]), ASKED, "{path}");
        }
        let effect = named_and_not("/variants?effect=deleterious", &[]);
        assert_eq!(effect, ASKED_BY_NAME);
        // Not one of them.
        assert_eq!(named_and_not("/nodeterminate", &[]), HELD);
    }

    #[test]
    fn a_verb_right_before_a_thing_in_one_word_is_a_write() {
        for path in [
            "/clearcart",
            "/emptytrash",
            "/resetpassword",
            "/createuser",
            "/addtocart",
            "/eraseuser",
            "/logoffuser",
            "/CREATEUSER.php",
            "/clearcartitems",
            "/ajax.php?action=resetuserpassword",
            "/items?additems=7",
            "/updateuser",
            "/changepassword",
            "/saveprofile",
            "/editcomment",
            "/addtobag",
            "/additemtocart.php",
            "/ajax.php?action=addproducttocart",
            "/additemstobasket",
            // The two next to each other are like one word.
            "/clear-cart",
            "/api/clearCart",
            "/Cart/ClearCart",
            "/ajax.php?action=clear_cart",
            "/mail/emptyTrash",
            "/cart/clear-cart-items",
        ] {
            assert_eq!(named_and_not(path, &[]), HELD, "{path}");
            assert_eq!(judged("GET", path), CliEffect::Write, "{path}");
        }
        for path in [
            "/address",
            "/additional",
            "/addons",
            "/settings",
            "/resettlement",
            "/clearance",
            "/created",
            "/updateditems",
            "/changelog",
            "/editors",
            "/saveditems",
            "/logs?logoffset=20",
            // Who made it, and what a page got.
            "/items?createuserid=7",
            "/items?sort=createusername",
            "/session?resetpasswordtoken=7",
            // The verb is not at the start.
            "/recreateuser",
            // The last word is no thing.
            "/additemtotal",
            "/addtotal",
        ] {
            assert_eq!(named_and_not(path, &[]), ASKED, "{path}");
            assert_eq!(judged("GET", path), CliEffect::Read, "{path}");
        }
        // With something else than a `-` or a `_` between, the two only may be one.
        for path in [
            "/items?clear=1&cart=7",
            "/items?sort=clear&cart=7",
            "/items?q=clear+cart",
        ] {
            assert_eq!(named_and_not(path, &[]), ASKED_BY_NAME, "{path}");
            assert_eq!(judged("GET", path), CliEffect::Read, "{path}");
        }
        let slug = named_and_not("/help/{id0}", &[("id0", "how-to-clear-cart-items")]);
        assert_eq!(slug, ASKED_BY_NAME);
    }

    #[test]
    fn a_verb_as_a_part_of_the_path_beside_a_thing_is_a_write() {
        for path in [
            "/cart/clear",
            "/clear/cart",
            "/trash/empty",
            "/mail/trash/empty",
            "/api/v1/cart/clear",
            "/Cart/Clear",
            "/%63art/cle%61r",
            "/cart/clear/",
            // An ending is no part of the verb or of the thing.
            "/cart/clear.json",
            "/clear/cart.php",
            "/sys/log/clear.do",
            "/cart/clear;v=1",
            // Slots and ids do not count.
            "/cart/{id0}/clear",
            "/cart/clear/{id0}",
            "/cart/7/clear",
            "/clear/7/cart",
            "/users/42/files/clear",
            "/users/{id0}/unblock",
            // The thing is the last word of its part.
            "/shopping-cart/clear",
            "/shoppingcart/empty",
            "/search_history/clear",
            "/recycle-bin/empty",
            "/cart/items/clear",
            "/notifications/clear",
            "/admin/cache/flush",
            "/managedDevices/{id0}/wipe",
            "/todos/clear",
            "/cart/clear-all",
            "/cart/clearAll",
            // One name that says both.
            "/clear-history",
            "/clearAllNotifications",
            "/emptyShoppingCart",
            "/api/cache_clear",
            // The mark of the router does not make it a page.
            "/cart/clear?_rsc=1a2b3",
            "/cart/clear/edit",
            // They go out as `/cart/clear`.
            "/cart\\clear",
            "/cart/x/../clear",
            "/cart/x/y/%2e%2E/./../clear",
        ] {
            assert_eq!(named_and_not(path, &[]), HELD, "{path}");
            assert_eq!(judged("GET", path), CliEffect::Write, "{path}");
        }
        assert_eq!(judged("TRACE", "/cart/clear"), CliEffect::Write);
        let refused = run_gate(
            &command("get-it", "GET", "/cart/{id0}/clear"),
            &record([("id0", "7".to_owned())]),
            false,
        );
        let refused = refused.expect("a write");
        assert!(
            refused.ends_with("its address holds \"clear\""),
            "{refused}"
        );
    }

    #[test]
    fn a_verb_as_a_part_of_the_path_beside_no_thing_is_a_read() {
        for path in [
            "/clear",
            "/empty",
            "/api/v2/clear",
            "/weather/clear",
            "/weather/clear/7",
            "/icons/clear",
            "/entries/en/clear",
            "/_next/data/b1/clear.json",
            "/docs/Web/API/Storage/clear",
            // The clear ones of a shop.
            "/bags/clear",
            "/collections/clear/products.json",
            // They end like a log, a bin and a bag.
            "/catalog/clear",
            "/blog/empty",
            "/cabin/empty",
            "/airbag/empty",
            // Something else than an id stands between.
            "/cart/view/clear",
            "/cart/../clear",
            // Part of a name.
            "/cart/clearance",
            "/cart/empty-state",
            "/cart/unclear",
            "/cart-empty",
            "/clear-history-guide",
            // Lists, states and forms.
            "/items/archive",
            "/users/register",
            // The query names no part.
            "/items?cart=clear",
            "/items?action=clear_history",
            "/cart?clear=1",
            "/cart?view=empty",
        ] {
            assert_eq!(judged("GET", path), CliEffect::Read, "{path}");
        }
        // What fills a slot is the name of something.
        for path in ["/cart/{id0}", "/{id0}/cart"] {
            let filled = named_and_not(path, &[("id0", "clear")]);
            assert_eq!(filled, ASKED_BY_NAME, "{path}");
        }
    }

    #[test]
    fn a_del_in_the_path_deletes_by_what_stands_beside_it() {
        for path in [
            // The ending of a program.
            "/board/del.php",
            "/board/del.php?id=7",
            "/%64el.php",
            "/board/del.do;jsessionid=1A2B",
            "/deluser.php",
            "/userdel.asp",
            "/del_post.php",
            "/cart_del_item.php",
            "/board/boardDelPro.jsp",
            "/board_del_save.asp",
            "/user!del.action",
            "/flight/del.php",
            // Two words that say it.
            "/bbs/del_ok.asp",
            "/BBS/DEL_OK.ASP",
            "/bbs/boardDelProc.jsp",
            "/board_del_ok",
            "/comment_del.php",
            "/comment_del",
            "/api/comment_del.json",
            "/comment-del",
            "/del-item",
            "/api/delComment",
            "/api/delPost",
            "/delUser.do",
            "/board/boardDel",
            // An id behind it, in the path or in the query.
            "/item/del/7",
            "/board/del/7",
            "/board/del/{id0}",
            "/del_post/7",
            "/deluser/7",
            "/ITEM/DEL/7",
            "/ITEM/DEL/{id0}",
            "/Article/del/id/7",
            "/index.php/Admin/Goods/del/goods_id/7.html",
            "/Admin/News/dodel/id/7",
            "/article/del?id=7",
            "/article/del?article_id=7",
            "/board/del?boardNo=7",
            "/board/del?bno=7",
            "/board_del?no=7",
            "/dodel?id=7",
            "/deluser?id=7",
            "/cart_del_item?id=7",
            // The end of the path behind an id, or beside a thing.
            "/user/7/del",
            "/board/{id0}/del/",
            "/item/del",
            "/item/del.json",
            "/del/comment/7",
            "/board/x/../7/del",
        ] {
            assert!(takes_a_thing_away(path), "{path}");
            assert_eq!(named_and_not(path, &[]), HELD, "{path}");
        }
        for path in [
            // An airport.
            "/flights/DEL",
            "/flights/DEL-BOM",
            "/flights/DEL.aspx",
            "/airports/DEL",
            "/airports/DEL/7",
            "/flights/bom-del",
            "/transport/flights/bom/del/270105/",
            "/routes/bom/del/2027-01-05",
            // Spanish and Italian.
            "/costa-del-sol",
            "/costaDelSol",
            "/noticias/del/dia",
            "/noticias/del?page=7",
            "/noticias/del?pageNo=7",
            "/noticias/del/2026-12-31",
            "/noticias/del/no",
            "/mapa-del-sitio.php",
            "/mapa_del_sitio.php",
            "/wiki/Costa_del_Sol",
            "/wiki/Nome_del_file",
            "/nome-del-file",
            // Names and words.
            "/model",
            "/models/7",
            "/delta",
            "/delivery",
            "/delaware",
            "/delegates/7",
            "/citadel/7",
            "/product/dell",
            "/del-monte",
            "/DelMonte",
            "/wiki/Del_Taco?oldid=7",
            "/wiki/Ctrl_Alt_Del",
            "/CtrlAltDel",
            "/wiki/Faust,_f\u{f8}rste_del",
            "/wiki/F%C3%B8rste_del",
            "/api/user/isDel",
            "/api/user/isDel/7",
            // The id of something else in the query.
            "/v1/deliveries/del_8Kq2xY?account_id=7",
            "/brands/del_monte?store_id=3",
            "/restaurants/del_mar?cid=mail",
            "/board_del.html?no=7",
            // The command of a database, a package and a tool.
            "/commands/del",
            "/package/del",
            "/npm/del@7.1.0/index.html",
            "/man/deluser.8.html",
            "/docs/hash_del.html",
            "/js/del_ok.js",
            "/blob/main/list_del.c",
        ] {
            assert!(!takes_a_thing_away(path), "{path}");
            assert_eq!(named_and_not(path, &[])[0], CliEffect::Read, "{path}");
        }
        // A picture and a piece of a script.
        for path in ["/img/btn_del.gif", "/js/delComment.1a2b.js"] {
            assert!(!takes_a_thing_away(path), "{path}");
        }
        let refused = run_gate(
            &command("get-it", "GET", "/board/del.php"),
            &record([("id", "7".to_owned())]),
            false,
        );
        let refused = refused.expect("a write");
        assert!(refused.ends_with("its address holds \"del\""), "{refused}");
        // Only with an id it is one.
        let by_id = command("get-it", "GET", "/article/del");
        assert_eq!(run_gate(&by_id, &record([]), false), None);
        let refused = run_gate(&by_id, &record([("id", "7".to_owned())]), false);
        let refused = refused.expect("a write");
        assert!(refused.ends_with("its address holds \"del\""), "{refused}");
        // A header is no query.
        let header = record([("x-request-id", "7".to_owned())]);
        assert_eq!(run_gate(&by_id, &header, false), None);
    }

    #[test]
    fn an_address_takes_a_thing_away_by_a_verb_beside_it() {
        for address in [
            "/clear-cart",
            "/clearCart",
            "/clear_cart",
            "/clearcart.php",
            "/emptyTrash",
            "/erase-account",
            "/clear-cart-items",
            "/clearHistory",
            "/clear-all-notifications",
            "/empty-shopping-cart",
            "/cart-clear",
            "/ajax.php?action=cache_clear",
            "/ajax.php?action=clear_cart",
            "/ajax.php?clearCart=7",
            "/cart/clear",
            "/cart/7/clear",
            "/cart/clear/7",
            "/clear/cart.json",
            "/trash/empty",
            "/account/erase",
            "/history/clear?from=7",
            "/devices/7/wipe",
            "/wipeDevice",
            "/users-wipe",
            "/api/devicewipe",
            // A shop answers this one with the empty cart.
            "/cart/clear.js",
            "/cart/clearAll.js",
            "/lib/ajax.js?action=clear_cart",
        ] {
            assert!(takes_a_thing_away(address), "{address}");
        }
        for address in [
            "/account/reset",
            "/reset-password",
            "/cart/add",
            "/add-to-cart",
            "/users/7/unblock",
            "/cache/flush",
            "/clear",
            "/clearance",
            "/weather/clear",
            // Goods of a shop.
            "/clear-bags",
            "/clear-bag",
            "/bags/clear",
            "/clear-glass-basket",
            "/cart-empty",
            // A swipe.
            "/api/profile-swipe",
            "/user-swipe",
            "/productSwipe",
            "/userswipe",
            "/ajax.php?action=message_swipe",
            // Files.
            "/static/js/EmptyCart.chunk.js.map",
            "/static/js/EmptyCart.1a2b3c4d.chunk.js",
            "/static/chunks/clear-cart.js",
            "/_nuxt/EmptyTrash.a1b2.js",
            "/_next/static/chunks/app/cart/empty/page-1a2b.js",
            "/assets/cart/clear/index.mjs",
            "/assets/clear-cart.css",
            "/images/empty-cart.svg",
            // A text about it.
            "/clear-cart-policy",
            "/how-to-clear-cart",
            "/cart?clear=1",
            "/cart?sort=clear",
        ] {
            assert!(!takes_a_thing_away(address), "{address}");
        }
        assert_eq!(named_and_not("/api/user-swipe", &[]), ASKED);
    }

    #[test]
    fn an_operation_takes_a_thing_away_by_a_verb_and_a_thing_in_its_name() {
        for name in [
            "clearCart",
            "ClearCart",
            "emptytrash",
            "cart/clear",
            "cart.clear",
            "trash.empty",
            "clearMyCart",
            "clearBag",
            "clearSearchHistory",
            "clearCartById",
            "ClearCartMutation",
            "woocommerce_clear_cart",
            "shop.cart.emptyAll",
            "wipeDevice",
            "delComment",
            "user_del",
        ] {
            assert!(operation_takes_a_thing_away(name), "{name}");
        }
        for name in [
            "ClearWeather",
            "ResetFilters",
            "CartItems",
            "isCartEmpty",
            "cart_empty",
            "clearanceItems",
            "getItemsDelCarrito",
            "CtrlAltDel",
            "profileSwipe",
            "Model",
            "clear",
            "cart",
        ] {
            assert!(!operation_takes_a_thing_away(name), "{name}");
        }
    }

    #[test]
    fn a_command_without_evidence_prints_no_evidence_line() {
        let mut data = compile(&[call("e", "https://t.example/x")]);
        data.commands[0].evidence_request_ids.clear();
        assert!(!describe_cli(&data, None).contains("evidence"));
    }

    #[test]
    fn call_without_status_does_not_change_last_status() {
        let with = |id: &str, status| CapturedCall {
            status,
            ..call(id, "https://t.example/s")
        };
        let data = compile(&[
            with("s", Some(200)),
            with("s2", None),
            with("s3", Some(404)),
            with("s4", None),
        ]);
        assert_eq!(
            data.commands[0].desc,
            "Observed GET 4 time(s), last status 404."
        );
    }

    #[test]
    fn a_held_call_gives_no_last_status() {
        let answered = |id: &str, status| CapturedCall {
            status: Some(status),
            held: status == 204,
            ..call(id, "https://t.example/s")
        };
        let (sent, held) = (|id| answered(id, 200), |id| answered(id, 204));
        let last = |calls: &[CapturedCall]| compile(calls).commands[0].desc.clone();
        let of_the_site = "Observed GET 2 time(s), last status 200.";
        assert_eq!(last(&[sent("s"), held("h")]), of_the_site);
        assert_eq!(last(&[held("h"), sent("s")]), of_the_site);
        assert_eq!(last(&[held("h")]), "Observed GET 1 time(s), no status.");
    }

    #[test]
    fn name_comes_from_first_request_id_with_a_value_and_is_cut_at_40_chars() {
        let opts = CompileOptions {
            names: Some(strings([
                ("n1", ""),
                ("n2", "Second ID wins"),
                ("n3", &format!("{} y z", "x".repeat(39))),
            ])),
            ..CompileOptions::default()
        };
        let calls = [
            call("n1", "https://t.example/a"),
            call("n2", "https://t.example/a"),
            call("n3", "https://t.example/b"),
            call("n4", "https://t.example/a/b"),
            call("n5", "https://t.example/a-b"),
        ];
        let data = compile_cli(&calls, &opts).expect("compiles");
        // The cut leaves a trailing dash, which is dropped. Two paths that slug
        // alike get "-x".
        assert_eq!(
            names(&data),
            [
                "second-id-wins",
                "x".repeat(39).as_str(),
                "get-a-b",
                "get-a-b-x"
            ]
        );
    }

    #[test]
    fn serialized_field_names_match_typescript() {
        let captured: CapturedCall = serde_json::from_value(json!({
            "requestId": "post",
            "method": "POST",
            "url": "https://shop.example/api/items?q=hat",
            "resourceType": "Fetch",
            "status": 201,
            "mimeType": "application/json",
            "requestHeaders": { "X-CSRF-Token": "v" },
            "requestPostData": "{\"title\":\"Hat\"}",
            "responseBody": "{\"ok\":true}"
        }))
        .expect("camelCase call");
        let data = compile(&[captured]);
        let saved = serde_json::to_string(&data).expect("serializes");
        assert_eq!(
            saved,
            r#"{"site":"shop-example","title":"shop-example","baseUrl":"https://shop.example","commands":[{"name":"post-api-items","desc":"Observed POST 1 time(s), last status 201.","method":"POST","path":"/api/items","effect":"write","evidenceRequestIds":["post"],"params":{},"query":{"q":{"kind":"string","required":false}},"body":{"json":{"title":{"kind":"string","required":false}}},"sessionHeaders":["x-csrf-token"],"responsePointers":["/ok"]}],"writes":false}"#
        );
        assert_eq!(
            serde_json::from_str::<CliData>(&saved).expect("loads"),
            data
        );
    }

    #[test]
    fn percent_encodes_caret_in_path_like_url_standard() {
        let data = compile(&[call("u", "https://h.example/a^b/c")]);
        assert_eq!(data.commands[0].path, "/a%5Eb/c");
        assert_eq!(data.commands[0].name, "get-a5eb-c");
        // An opaque path keeps it.
        let named = CompileOptions {
            site: Some("s".to_owned()),
            ..CompileOptions::default()
        };
        let opaque = compile_cli(&[call("u", "foo:a^b")], &named).expect("compiles");
        assert_eq!(opaque.commands[0].path, "a^b");

        let by_id = CliCommand {
            params: record([("id0", param(CliParamKind::String, true))]),
            ..command("cmd", "GET", "/a^b/{id0}?k=1^2")
        };
        assert_eq!(
            build_cli_request("https://h.example", &by_id, &strings([("id0", "v^w")])),
            built("https://h.example/a%5Eb/v%5Ew?k=1^2", "GET", None)
        );
        // The raw segment a broken escape falls back to is the encoded one.
        let item = CliCommand {
            path: "/x/{id0}".to_owned(),
            ..by_id
        };
        let source = CapturedFlagSource {
            url: "https://h.example/x/a^%zz".to_owned(),
            ..CapturedFlagSource::default()
        };
        assert_eq!(
            captured_flag_values(&item, &[source]),
            strings([("id0", "a%5E%zz")])
        );
    }

    #[test]
    fn saved_command_flags_load_in_javascript_key_order() {
        let saved: CliCommand = serde_json::from_str(
            r#"{"name":"c","desc":"d","method":"POST","path":"/x","effect":"write","evidenceRequestIds":["r"],"params":{},"query":{"b":{"kind":"string","required":false},"10":{"kind":"int","required":false},"2":{"kind":"int","required":true}},"body":{"json":{"z":{"kind":"string","required":false},"1":{"kind":"int","required":false}}},"sessionHeaders":[],"responsePointers":[]}"#,
        )
        .expect("loads");
        let data = CliData {
            site: "s".to_owned(),
            title: "t".to_owned(),
            base_url: "https://h.example".to_owned(),
            commands: vec![saved],
            writes: false,
        };
        assert_eq!(
            describe_cli(&data, None),
            "s  https://h.example\nwrites: off\n\nc\n  POST /x\n  effect: write\n  --2 int required query\n  --10 int query\n  --b string query\n  --1 int json\n  --z string json\n  evidence: r\n"
        );
        // The first required flag without a value is the one reported.
        assert_eq!(
            build_cli_request(
                "https://h.example",
                &data.commands[0],
                &strings([("b", "x"), ("z", "y"), ("1", "5")])
            ),
            Err("missing 2".to_owned())
        );
    }

    #[test]
    fn broken_extract_of_saved_command_drops_on_load() {
        let saved = |extract: Value| {
            let mut raw =
                serde_json::to_value(command("get-search", "GET", "/search")).expect("value");
            raw["extract"] = extract;
            serde_json::from_value::<CliCommand>(raw).expect("loads")
        };
        assert_eq!(
            saved(json!({ "selector": "", "limit": 5, "fields": [] })).extract,
            None
        );
        assert_eq!(saved(json!("li")).extract, None);
        let kept =
            saved(json!({ "selector": " li ", "fields": [{ "name": "t", "attr": "text" }] }));
        assert_eq!(
            kept.extract,
            Some(CliExtract {
                selector: "li".to_owned(),
                limit: 5,
                fields: vec![field("t", None, None)]
            })
        );
        assert_eq!(kept.name, "get-search");
    }

    #[test]
    fn describe_writes_flags_and_extract_and_lists_names_for_unknown_command() {
        let data = shop();
        let all = "shop  https://shop.example\nwrites: on\n\n\
get-orders-id0\n  GET /orders/{id0}\n  effect: read\n  --id0 string required path\n  --page int required query\n  --a b string query\n  session headers: x-csrf-token, x-xsrf\n  evidence: a, b\n\n\
post-items\n  POST /items\n  effect: write\n  --title string json\n  --n int required json\n  evidence: c\n\n\
post-login\n  POST /login\n  effect: write\n  --user name string form\n  --ok bool form\n  evidence: d\n\n\
get-search\n  GET /search\n  effect: read\n  extract: li.row  limit 3\n    title text h2\n    link attr href a\n  evidence: e\n";
        assert_eq!(describe_cli(&data, None), all);
        // An empty name means every command, as in the TypeScript's truthiness check.
        assert_eq!(describe_cli(&data, Some("")), all);
        assert_eq!(
            describe_cli(&data, Some("nope")),
            "shop  https://shop.example\nwrites: on\n\nUnknown action: nope\nAvailable actions: get-orders-id0, post-items, post-login, get-search"
        );
    }

    #[test]
    fn curl_export_builds_path_query_and_body_placeholders() {
        let expected = [
            "# shop https://shop.example",
            "# writes: on",
            "# BASE is the site origin. Flags are placeholders. Captured secrets are not included.",
            "# UA is your client's User-Agent, e.g. \"my-tool/1.0 (you@example.com)\". Some APIs require one.",
            r#"# Escape the value of a JSON text field: \" for a double quote, \\ for a backslash, \n for a line break."#,
            "# url_encode writes a value into the URL, so give each value as it is. Define it first, like BASE and UA.",
            URL_ENCODE,
            "",
            "# get-orders-id0  GET /orders/{id0}  read",
            r#"url_encode && curl -sS -A "$UA" -X GET "$BASE/orders/$(url_encode "$flag_id0")?page=$(url_encode "$flag_page")&a%20b=$(url_encode "$flag_a_b")""#,
            "",
            "# post-items  POST /items  write",
            r#"curl -sS -A "$UA" -X POST "$BASE/items" -H 'content-type: application/json' --data '{"title":"'"$flag_title"'","n":'"$flag_n"'}'"#,
            "",
            "# post-login  POST /login  write",
            r#"curl -sS -A "$UA" -X POST "$BASE/login" --data-urlencode 'user%20name='"$flag_user_name" --data-urlencode 'ok='"$flag_ok""#,
            "",
            "# get-search  GET /search  read",
            "# reads 3: title, link",
            "# selector: li.row",
            "curl -sS -A \"$UA\" -X GET \"$BASE/search\"",
            "",
        ];
        assert_eq!(export_curl(&shop()), expected.join("\n"));
    }

    #[test]
    fn curl_export_asks_for_no_body_of_a_head_call() {
        let call = |method: &str, url: &str| CapturedCall {
            request_id: "1".to_owned(),
            method: method.to_owned(),
            url: url.to_owned(),
            ..CapturedCall::default()
        };
        let script = export_curl(&compile(&[
            call("HEAD", "https://a.test/api/ping"),
            call("HEAD", "https://a.test/api/files?name=a"),
            call("GET", "https://a.test/api/items"),
        ]));
        for line in [
            r#"curl -sS -A "$UA" --head "$BASE/api/ping""#,
            r#"--head "$BASE/api/files?name="#,
            r#"curl -sS -A "$UA" -X GET "$BASE/api/items""#,
        ] {
            assert!(script.contains(line), "{line}: {script}");
        }
        assert!(!script.contains("-X HEAD"), "{script}");
    }

    #[test]
    fn curl_export_leaves_quotes_off_int_and_bool_json_flags_only() {
        let command = CliCommand {
            body: Some(CliBody {
                json: Some(record([
                    ("qty", optional(CliParamKind::Int)),
                    ("gift", optional(CliParamKind::Bool)),
                    ("note", optional(CliParamKind::String)),
                ])),
                form: None,
            }),
            ..command("post-items", "POST", "/items")
        };
        let data = CliData {
            commands: vec![command],
            ..shop()
        };
        assert!(export_curl(&data).contains(
            r#"--data '{"qty":'"$flag_qty"',"gift":'"$flag_gift"',"note":"'"$flag_note"'"}'"#
        ));
    }

    fn built(url: &str, method: &str, body: Option<&str>) -> Result<BuiltCliRequest, String> {
        Ok(BuiltCliRequest {
            url: url.to_owned(),
            method: method.to_owned(),
            body: body.map(str::to_owned),
            headers: Record::new(),
        })
    }

    #[test]
    fn builds_request_by_filling_path_query_and_body() {
        let data = shop();
        let (orders, items, login) = (&data.commands[0], &data.commands[1], &data.commands[2]);
        assert_eq!(
            build_cli_request(
                "https://shop.example",
                orders,
                &strings([("id0", "a b/é"), ("page", "2"), ("a b", "x y&z")])
            ),
            built(
                "https://shop.example/orders/a%20b%2F%C3%A9?page=2&a+b=x+y%26z",
                "GET",
                None
            )
        );
        assert_eq!(
            build_cli_request(
                "https://shop.example",
                items,
                &strings([("title", "Hat \"L\""), ("n", "2")])
            ),
            built(
                "https://shop.example/items",
                "POST",
                Some(r#"{"title":"Hat \"L\"","n":2}"#)
            )
        );
        assert_eq!(
            build_cli_request(
                "https://shop.example/",
                login,
                &strings([("user name", "a b&c"), ("ok", "true")])
            ),
            built(
                "https://shop.example/login",
                "POST",
                Some("user+name=a+b%26c&ok=true")
            )
        );
        // No field has a value, so there is no body.
        assert_eq!(
            build_cli_request("https://shop.example", login, &Record::new()),
            built("https://shop.example/login", "POST", None)
        );
        // The path replaces the base URL's own path and query.
        let flat = CliCommand {
            params: Record::new(),
            path: "/x".to_owned(),
            ..orders.clone()
        };
        assert_eq!(
            build_cli_request(
                "https://shop.example/api/v1?keep=1",
                &flat,
                &strings([("page", "1")])
            ),
            built("https://shop.example/x?page=1", "GET", None)
        );
    }

    #[test]
    fn no_request_when_required_flag_missing_or_base_url_invalid() {
        let data = shop();
        let (orders, items) = (&data.commands[0], &data.commands[1]);
        let run = |base: &str, command: &CliCommand, inputs| {
            build_cli_request(base, command, &strings(inputs))
        };
        assert_eq!(
            run("https://shop.example", orders, [("page", "2"), ("x", "")]),
            Err("missing id0".to_owned())
        );
        // An empty value is a missing one.
        assert_eq!(
            run("https://shop.example", orders, [("id0", ""), ("page", "2")]),
            Err("missing id0".to_owned())
        );
        assert_eq!(
            run("https://shop.example", orders, [("id0", "7"), ("x", "")]),
            Err("missing page".to_owned())
        );
        assert_eq!(
            run("https://shop.example", items, [("title", "Hat"), ("x", "")]),
            Err("missing n".to_owned())
        );
        assert_eq!(
            run("nope", orders, [("id0", "7"), ("page", "2")]),
            Err("Invalid URL".to_owned())
        );
        assert_eq!(
            run("", orders, [("id0", "7"), ("page", "2")]),
            Err("Invalid URL".to_owned())
        );
    }

    #[test]
    fn existing_query_name_replaces_first_value_and_removes_the_rest() {
        let orders = shop().commands.remove(0);
        let command = CliCommand {
            params: Record::new(),
            path: "/p?page=9&z=%zz&page=8".to_owned(),
            ..orders
        };
        assert_eq!(
            build_cli_request(
                "https://shop.example",
                &command,
                &strings([("page", "2"), ("a b", "new")])
            ),
            built("https://shop.example/p?page=2&z=%25zz&a+b=new", "GET", None)
        );
    }

    #[test]
    fn json_body_holds_each_flag_at_the_type_of_its_kind() {
        let command = CliCommand {
            body: Some(CliBody {
                json: Some(record([
                    ("qty", param(CliParamKind::Int, true)),
                    ("gift", optional(CliParamKind::Bool)),
                    ("note", optional(CliParamKind::String)),
                ])),
                form: None,
            }),
            ..command("post-items", "POST", "/items")
        };
        let built = build_cli_request(
            "https://shop.example",
            &command,
            &strings([("qty", "2"), ("gift", "true"), ("note", "2")]),
        )
        .expect("builds");
        // A string flag keeps its text, even where the text reads as a number or a bool.
        assert_eq!(
            built.body.as_deref(),
            Some(r#"{"qty":2,"gift":true,"note":"2"}"#)
        );
    }

    #[test]
    fn json_body_leaves_an_optional_flag_without_a_value_out() {
        let command = CliCommand {
            body: Some(CliBody {
                json: Some(record([
                    ("qty", param(CliParamKind::Int, true)),
                    ("gift", optional(CliParamKind::Bool)),
                ])),
                form: None,
            }),
            ..command("post-items", "POST", "/items")
        };
        let built = build_cli_request("https://shop.example", &command, &strings([("qty", "2")]))
            .expect("builds");
        assert_eq!(built.body.as_deref(), Some(r#"{"qty":2}"#));
    }

    #[rstest]
    #[case::integer(CliParamKind::Int, "2", r#"{"f":2}"#)]
    #[case::negative(CliParamKind::Int, "-7", r#"{"f":-7}"#)]
    #[case::smallest(
        CliParamKind::Int,
        "-9223372036854775808",
        r#"{"f":-9223372036854775808}"#
    )]
    #[case::zero(CliParamKind::Int, "0", r#"{"f":0}"#)]
    #[case::zero_padded(CliParamKind::Int, "007", r#"{"f":"007"}"#)]
    // An int flag is a field the capture held as a JSON number, so any JSON number goes.
    #[case::decimal(CliParamKind::Int, "2.5", r#"{"f":2.5}"#)]
    #[case::past_i64(
        CliParamKind::Int,
        "9223372036854775808",
        r#"{"f":9223372036854775808}"#
    )]
    #[case::padded_with_space(CliParamKind::Int, " 2", r#"{"f":" 2"}"#)]
    #[case::plus_sign(CliParamKind::Int, "+5", r#"{"f":"+5"}"#)]
    #[case::true_flag(CliParamKind::Bool, "true", r#"{"f":true}"#)]
    #[case::false_flag(CliParamKind::Bool, "false", r#"{"f":false}"#)]
    #[case::one_as_bool(CliParamKind::Bool, "1", r#"{"f":"1"}"#)]
    #[case::spelled_differently(CliParamKind::Bool, "True", r#"{"f":"True"}"#)]
    #[case::digits_as_string(CliParamKind::String, "12", r#"{"f":"12"}"#)]
    #[case::bool_as_string(CliParamKind::String, "true", r#"{"f":"true"}"#)]
    fn json_body_field_goes_out_at_the_type_of_its_kind(
        #[case] kind: CliParamKind,
        #[case] text: &str,
        #[case] body: &str,
    ) {
        let command = CliCommand {
            body: Some(CliBody {
                json: Some(record([("f", optional(kind))])),
                form: None,
            }),
            ..command("post-items", "POST", "/items")
        };
        let built = build_cli_request("https://shop.example", &command, &strings([("f", text)]));
        assert_eq!(
            built.ok().and_then(|built| built.body),
            Some(body.to_owned())
        );
    }

    proptest! {
        #[test]
        fn int_flag_goes_out_as_its_number_in_the_json_body(number: i64) {
            let command = CliCommand {
                body: Some(CliBody {
                    json: Some(record([("f", optional(CliParamKind::Int))])),
                    form: None,
                }),
                ..command("post-items", "POST", "/items")
            };
            let built = build_cli_request(
                "https://shop.example",
                &command,
                &strings([("f", &number.to_string())]),
            );
            let body = built
                .ok()
                .and_then(|built| built.body)
                .and_then(|body| serde_json::from_str::<Value>(&body).ok());
            prop_assert_eq!(body, Some(json!({ "f": number })));
        }
    }

    #[test]
    fn typed_json_body_leaves_path_and_query_values_as_text() {
        let command = CliCommand {
            params: record([("id0", param(CliParamKind::String, true))]),
            query: record([("page", optional(CliParamKind::Int))]),
            body: Some(CliBody {
                json: Some(record([("qty", optional(CliParamKind::Int))])),
                form: None,
            }),
            ..command("put-items-id0", "PUT", "/items/{id0}")
        };
        assert_eq!(
            build_cli_request(
                "https://shop.example",
                &command,
                &strings([("id0", "7 a"), ("page", "2"), ("qty", "3")])
            ),
            built(
                "https://shop.example/items/7%20a?page=2",
                "PUT",
                Some(r#"{"qty":3}"#)
            )
        );
    }

    #[test]
    fn nested_json_flags_keep_their_captured_shape() {
        let data = compile(&[post(
            "p",
            "https://shop.example/api/items",
            r#"{"tags":["a","b"],"meta":{"x":1},"qty":2}"#,
        )]);
        let built = build_cli_request(
            "https://shop.example",
            &data.commands[0],
            &strings([
                ("tags", r#"["a","b"]"#),
                ("meta", r#"{"x":1}"#),
                ("qty", "3"),
            ]),
        )
        .expect("builds");
        assert_eq!(
            built.body.as_deref(),
            Some(r#"{"tags":["a","b"],"meta":{"x":1},"qty":3}"#)
        );
    }

    #[test]
    fn parse_extract_returns_a_reason_for_each_invalid_input() {
        let one = json!([{ "name": "t" }]);
        let seven: Vec<Value> = (0..7).map(|i| json!({ "name": format!("f{i}") })).collect();
        let with_field = |field: Value| json!({ "selector": "a", "fields": [field] });
        let cases = [
            (json!([]), "extract must be an object"),
            (json!("li"), "extract must be an object"),
            (json!({}), "extract.selector is required"),
            (
                json!({ "selector": 5, "fields": one }),
                "extract.selector is required",
            ),
            (
                json!({ "selector": "  ", "fields": one }),
                "extract.selector is required",
            ),
            (
                json!({ "selector": "a".repeat(401), "fields": one }),
                "extract.selector is invalid",
            ),
            (
                json!({ "selector": "a", "limit": 5.5, "fields": one }),
                "extract.limit must be an integer from 1 to 20",
            ),
            (
                json!({ "selector": "a", "limit": "5", "fields": one }),
                "extract.limit must be an integer from 1 to 20",
            ),
            (
                json!({ "selector": "a" }),
                "extract.fields needs 1 to 6 fields",
            ),
            (
                json!({ "selector": "a", "fields": [] }),
                "extract.fields needs 1 to 6 fields",
            ),
            (
                json!({ "selector": "a", "fields": seven }),
                "extract.fields needs 1 to 6 fields",
            ),
            (with_field(json!("x")), "extract field must be an object"),
            (
                with_field(json!({ "name": "1a" })),
                "extract field name must be a short identifier",
            ),
            (
                with_field(json!({ "name": "a".repeat(42) })),
                "extract field name must be a short identifier",
            ),
            (
                json!({ "selector": "a", "fields": [{ "name": "t" }, { "name": "t" }] }),
                "duplicate extract field: t",
            ),
            (
                with_field(json!({ "name": "t", "selector": "  " })),
                "extract field t has a bad selector",
            ),
            (
                with_field(json!({ "name": "t", "selector": 5 })),
                "extract field t has a bad selector",
            ),
            (
                with_field(json!({ "name": "t", "attr": "1x" })),
                "extract field t has a bad attr",
            ),
            (
                with_field(json!({ "name": "t", "attr": 5 })),
                "extract field t has a bad attr",
            ),
        ];
        for (raw, error) in cases {
            assert_eq!(parse_extract(&raw), Err(error.to_owned()), "{raw}");
        }
        assert_eq!(parse_extract(&Value::Null), Ok(None));
    }

    #[test]
    fn trims_selector_but_checks_field_selector_length_and_controls_before_trim() {
        let parsed = parse_extract(&json!({
            "selector": "\n a b \t",
            "limit": 20.0,
            "fields": [{ "name": "t", "selector": " .h ", "attr": "xlink:href" }]
        }));
        let expected = CliExtract {
            selector: "a b".to_owned(),
            limit: 20,
            fields: vec![field("t", Some(".h"), Some("xlink:href"))],
        };
        assert_eq!(parsed, Ok(Some(expected)));
        let nulls = json!({ "selector": "a", "limit": null, "fields": [{ "name": "t", "selector": null, "attr": null }] });
        let plain = CliExtract {
            selector: "a".to_owned(),
            limit: 5,
            fields: vec![field("t", None, None)],
        };
        assert_eq!(parse_extract(&nulls), Ok(Some(plain)));
        let with_selector = |selector: String| {
            parse_extract(
                &json!({ "selector": "a", "fields": [{ "name": "t", "selector": selector }] }),
            )
        };
        let bad = Err("extract field t has a bad selector".to_owned());
        assert_eq!(with_selector("x\n".to_owned()), bad);
        assert_eq!(with_selector(format!(" {}  ", "x".repeat(199))), bad);
        assert!(with_selector(format!(" {} ", "x".repeat(198))).is_ok());
    }

    #[test]
    fn reads_captured_values_from_path_and_body_and_drops_unsafe_ones() {
        let string = || optional(CliParamKind::String);
        let command = CliCommand {
            params: record([("id0", param(CliParamKind::String, true))]),
            query: record([("q", string()), ("big", string())]),
            body: Some(CliBody {
                json: Some(record(
                    ["title", "n", "f", "e", "s", "o", "c"].map(|name| (name, string())),
                )),
                form: None,
            }),
            ..command("post-items", "POST", "/items/{id0}")
        };
        let captured = captured_flag_values(
            &command,
            &[
                CapturedFlagSource {
                    url: format!(
                        "https://shop.example/items/%E0%A4%A?q=%20hi%20&big={}",
                        "x".repeat(501)
                    ),
                    request_post_data: Some(
                        r#"{"title":"T","n":5.0,"f":0.1,"e":1e21,"s":1e-7,"o":{"a":1},"c":"a\nb"}"#
                            .to_owned(),
                    ),
                    request_headers: None,
                },
                CapturedFlagSource {
                    url: "https://shop.example/items/a%20b?q=later&big=ok".to_owned(),
                    ..CapturedFlagSource::default()
                },
                CapturedFlagSource {
                    url: "bad".to_owned(),
                    ..CapturedFlagSource::default()
                },
            ],
        );
        // The broken escape stays raw, the 501-character value waits for a later
        // call, the object and the value with a line break are left out, and
        // numbers read as String(value).
        let expected = strings([
            ("id0", "%E0%A4%A"),
            ("q", "hi"),
            ("title", "T"),
            ("n", "5"),
            ("f", "0.1"),
            ("e", "1e+21"),
            ("s", "1e-7"),
            ("big", "ok"),
        ]);
        assert_eq!(keys(&captured), keys(&expected));
        assert_eq!(captured, expected);
    }

    #[test]
    fn writes_numbers_like_javascript_string() {
        let cases = [
            (5.0, "5"),
            (-0.0, "0"),
            (1.5, "1.5"),
            (-1.5e-10, "-1.5e-10"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (123456789012345680000.0, "123456789012345680000"),
            (0.000001, "0.000001"),
            (1e-7, "1e-7"),
            (0.30000000000000004, "0.30000000000000004"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            // Two 17-digit strings are equally near; JavaScript takes the even one.
            (1972165110973718.0 + 0.25, "1972165110973718.2"),
            (1972165110973718.0 + 0.75, "1972165110973718.8"),
            (276394009951685.0 + 0.625, "276394009951685.62"),
            (f64::INFINITY, "Infinity"),
            (f64::NEG_INFINITY, "-Infinity"),
        ];
        for (value, text) in cases {
            assert_eq!(js_number(value), text);
        }
    }

    #[test]
    fn uri_decode_rejects_broken_escapes_and_encode_replaces_reserved_chars() {
        assert_eq!(decode_uri_component("a%20b%C3%A9"), Some("a bé".to_owned()));
        assert_eq!(decode_uri_component("100%"), None);
        assert_eq!(decode_uri_component("%zz"), None);
        assert_eq!(decode_uri_component("%E0%A4%A"), None);
        assert_eq!(decode_uri_component("%ff"), None);
        // A lead byte can't be completed by a literal character.
        assert_eq!(decode_uri_component("%C3é"), None);
        assert_eq!(
            encode_uri_component("a b/é!~*'()$&"),
            "a%20b%2F%C3%A9!~*'()%24%26"
        );
    }

    #[test]
    fn html_detection_uses_first_300_chars_and_javascript_whitespace() {
        let tail = "z".repeat(2_000);
        let cut = |body: String| present_raw_body(&body, false).body_cut;
        assert!(cut(format!("{}<HTML>{tail}", " ".repeat(290))));
        // Only "<ht" falls inside the first 300 characters.
        assert!(!cut(format!("{}<html>{tail}", " ".repeat(297))));
        // U+FEFF is whitespace in JavaScript and U+0085 is not.
        assert!(cut(format!("\u{feff}<Body>{tail}")));
        assert!(!cut(format!("\u{85}<body>{tail}")));
        assert!(!cut(format!("<html>{}", "z".repeat(1_494))));
        assert!(cut(format!("<html>{}", "z".repeat(1_495))));
        assert!(present_raw_body("<html>", true).body_cut);
        assert!(!present_raw_body("", true).body_cut);
    }

    #[test]
    fn drops_whole_surrogate_pair_straddling_the_cut() {
        // JavaScript would keep the lone high surrogate; a Rust string can't.
        let body = format!("<head>{}😀tail", "x".repeat(1_493));
        let shown = present_raw_body(&body, false);
        assert!(shown.body_cut);
        assert_eq!(shown.body, format!("<head>{}", "x".repeat(1_493)));
        let whole = format!("<head>{}😀tail", "x".repeat(1_492));
        assert_eq!(
            utf16_len(&present_raw_body(&whole, false).body),
            RAW_PREVIEW_CHARS
        );
    }

    #[test]
    fn json_viewer_check_trims_js_whitespace_and_counts_empty_items_as_extract() {
        let shown = |body: &str| run_json_body(&run_body(body)).is_some();
        assert!(shown("\u{feff}{}"));
        assert!(shown("\u{a0}[]\u{3000}"));
        assert!(!shown("\u{85}{}"));
        // JSON.parse turns 1e999 into Infinity and takes a lone surrogate escape.
        assert!(shown("[1e999]"));
        assert!(shown(r#"{"a":"\ud800"}"#));
        assert!(shown(&format!(
            "{}{}",
            "[".repeat(3_000),
            "]".repeat(3_000)
        )));
        for broken in [
            "{}x",
            "[1,]",
            "{'a':1}",
            "[01]",
            "[1.]",
            "[\u{a0}1]",
            "{",
            "\"str\"",
            "",
        ] {
            assert!(!shown(broken), "{broken}");
        }
        let empty_items = CliRunBody {
            items: Some(Vec::new()),
            ..run_body("{}")
        };
        assert_eq!(run_json_body(&empty_items), None);
        let not_cut = CliRunBody {
            body_cut: Some(false),
            ..run_body("{}")
        };
        assert_eq!(run_json_body(&not_cut), Some("{}"));
    }

    #[test]
    fn cuts_extract_values_at_500_chars_with_named_fields_and_numeric_keys_first() {
        let long = "y".repeat(600);
        let items = scrub_extract_items(
            &[strings([
                ("b", &long),
                ("2", "two"),
                ("1", "one"),
                ("jwt", "x eyJhbGciOiJIUzI1NiJ9.abc.def"),
                ("password", "p"),
            ])],
            &[field("missing", None, None), field("jwt", None, None)],
        );
        assert_eq!(keys(&items[0]), ["1", "2", "jwt", "b", "password"]);
        assert_eq!(items[0]["jwt"], "x ****");
        assert_eq!(items[0]["b"], "y".repeat(500));
        assert_eq!(items[0]["password"], "****");
        assert_eq!(scrub_extract_items(&[], &[]), Vec::<Record<String>>::new());
    }

    #[test]
    fn extract_script_job_is_json_with_no_body_for_get_and_head() {
        let spec = ExtractSpec {
            url: "https://s.example/q".to_owned(),
            method: "POST".to_owned(),
            headers: strings([("x-csrf-token", "a\"b")]),
            body: Some("x=1".to_owned()),
            extract: CliExtract {
                selector: "li".to_owned(),
                limit: 3,
                fields: vec![field("t", Some("h2"), None), field("l", None, Some("href"))],
            },
        };
        let expr = build_extract_expression(&spec);
        let job = r#"{"url":"https://s.example/q","method":"POST","headers":{"x-csrf-token":"a\"b"},"body":"x=1","timeoutMs":15000,"maxChars":2000000,"selector":"li","limit":3,"fields":[{"name":"t","selector":"h2"},{"name":"l","attr":"href"}],"noteNone":"selector matched nothing","noteCapped":"page read was capped"}"#;
        assert!(expr.starts_with(&format!(
            "\n(async () => {{\n  const job = {job}\n  const ac = new AbortController()\n"
        )));
        assert!(expr.ends_with("\n  }\n})()\n"));
        // The two lines whose backslashes the TypeScript template literal escapes.
        assert!(expr.contains(r#"const ctm = /charset\s*=\s*["']?([^;"'\s]+)/i.exec("#));
        assert!(expr.contains(r"value = value.replace(/\s+/g, ' ').trim()"));
        assert_eq!(expr.lines().count(), 76);
        for method in ["GET", "HEAD"] {
            let expr = build_extract_expression(&ExtractSpec {
                method: method.to_owned(),
                ..spec.clone()
            });
            assert!(!expr.contains(r#""body":"#), "{method}");
        }
    }
}
