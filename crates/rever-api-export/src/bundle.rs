//! The commands of one site as a CLI bundle (`api.json`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use rever_cli_spec::cli_spec::{
    CapturedCall, CliCommand, CliParamKind, Record, secret_header, slug_site,
};
use rever_cli_spec::shelf::{ShelfEndpoint, ShelfSite};
use rever_core::call_kind::CallKind;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::call::session_header;

/// The bundle version this rever reads. A bundle with a greater `version` is refused.
pub const BUNDLE_VERSION: u32 = 1;
pub const KIND: &str = "rever-api";
/// The User-Agent a call and the curl script send when the bundle names none.
/// Some APIs refuse a request without one.
pub const USER_AGENT: &str = "rever-api";
/// Whether rever's own path sweep could have sent the calls of `command`: a GET of a
/// sweep path with no query and no body. The sweep fetches inside the page, so the
/// capture cannot tell these calls from the page's own; a page call that carries a
/// query or a body is not one of them.
pub fn swept(command: &CliCommand) -> bool {
    command.method.eq_ignore_ascii_case("GET")
        && command.query.is_empty()
        && command.body.is_none()
        && rever_core::sweep::is_sweep_path(&command.path)
}

/// How many of the signed-in calls of a capture had a credential header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SentWith {
    #[serde(rename = "every")]
    Every,
    #[serde(rename = "some")]
    Part,
}

/// The credential headers of the captured `calls` to one origin, each call its status and
/// its request headers: `cookie`, `authorization` and each other one sent with a value whose
/// name says so ([`secret_header`]), as `x-api-key`. In lower case and sorted, each with
/// whether every signed-in call had it. A call is one when it sent any of them and was
/// answered with what it asked for: a refusal, a redirect to a login or no answer says
/// nothing of what is enough. `None` where that is not known: for a header that no such call
/// had, and for a `cookie` that some lack, since the app captures most requests before
/// their cookies are added and its HAR files say no more.
pub fn credentials_sent<'a, H>(
    calls: impl IntoIterator<Item = (Option<u16>, H)>,
) -> Record<Option<SentWith>>
where
    H: IntoIterator<Item = (&'a String, &'a String)>,
{
    let mut signed_in = 0;
    let mut had: BTreeMap<String, usize> = BTreeMap::new();
    for (status, headers) in calls {
        let sent: BTreeSet<String> = headers
            .into_iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(name, _)| name.to_ascii_lowercase())
            .filter(|name| is_credential(name))
            .collect();
        let answered = matches!(status, Some(200..=299 | 304));
        let counts = usize::from(answered && !sent.is_empty());
        signed_in += counts;
        for name in sent {
            *had.entry(name).or_default() += counts;
        }
    }
    let with = |calls: usize| match calls {
        0 => None,
        calls if calls == signed_in => Some(SentWith::Every),
        _ => Some(SentWith::Part),
    };
    had.into_iter()
        .map(|(name, calls)| {
            let with = with(calls).filter(|with| name != "cookie" || *with == SentWith::Every);
            (name, with)
        })
        .collect()
}

/// What the name of a token of one page or one moment holds, without its marks: the check
/// that a person or a real browser sends, and the csrf header of ASP.NET.
const ONE_TIME: [&str; 4] = [
    "captcha",
    "turnstile",
    "waftoken",
    "requestverificationtoken",
];

/// Whether the header `name`, in lower case, is a credential of the site. A csrf header is
/// none: it belongs to a command and not to the sign-in. Neither is a [`ONE_TIME`] token,
/// a mark that a call has no sign-in, or what signs in to a proxy. The name goes into the
/// guide as it is, so it may hold no other mark than these.
fn is_credential(name: &str) -> bool {
    let bare = name.replace(['-', '_', '.'], "");
    if ONE_TIME.iter().any(|part| bare.contains(part))
        || matches!(name, "no-auth" | "x-no-auth" | "proxy-authorization")
    {
        return false;
    }
    let plain = name.len() <= 80
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        });
    plain && secret_header(name) && !session_header(name)
}

/// The JSON type a captured body field had. It is what the field goes out as, and
/// it does not depend on how the value reads: `"01234"` is a string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JsonType {
    String,
    Number,
    Bool,
    Object,
    Array,
    Null,
}

impl JsonType {
    /// The JSON Schema type of a flag of this type.
    pub fn schema_type(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Number => "number",
            Self::Bool => "boolean",
            Self::Object => "object",
            Self::Array => "array",
            Self::Null => "null",
        }
    }

    /// The type of a field that was seen as `kind`: the compiler keeps the captured JSON
    /// type as that.
    pub fn of(kind: CliParamKind) -> Self {
        match kind {
            CliParamKind::String => Self::String,
            CliParamKind::Int => Self::Number,
            CliParamKind::Bool => Self::Bool,
            CliParamKind::Object => Self::Object,
            CliParamKind::Array => Self::Array,
            CliParamKind::Null => Self::Null,
        }
    }
}

/// The summary stored with an exported endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub purpose: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// One endpoint of the site: the compiler's command, which holds names and kinds
/// but no values, and how often it was seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiEndpoint {
    pub command: CliCommand,
    /// The JSON type each captured body field had. A field left out, as one that was seen
    /// with several types or in a bundle edited by hand, takes the types of its flag.
    #[serde(
        default,
        rename = "jsonTypes",
        skip_serializing_if = "Record::is_empty"
    )]
    pub json_types: Record<JsonType>,
    /// The group it is listed under, e.g. "users".
    pub tag: String,
    pub calls: u32,
    pub last_status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<Summary>,
}

impl ApiEndpoint {
    /// The names an answer had, as far as the capture tells: those at the top of a JSON
    /// object, no name of a secret, twelve at most. An answer that is a list has none.
    pub fn answer_names(&self) -> Vec<&str> {
        self.command
            .response_pointers
            .iter()
            .map(|pointer| pointer.strip_prefix('/').unwrap_or(pointer))
            .collect()
    }

    /// Why this crate cannot call it: it is a socket or a stream the capture never saw
    /// end, or it takes a multipart form and no other body. `None` for every other
    /// endpoint.
    pub fn not_callable(&self) -> Option<&'static str> {
        match self.command.kind {
            _ if self.command.multipart_only() => {
                Some("it takes a multipart form, which this tool cannot send.")
            }
            _ if self.command.also_called => None,
            CallKind::WebSocket => {
                Some("a WebSocket has no single answer. Open it with a WebSocket client.")
            }
            CallKind::EventStream if self.last_status == 0 => Some(
                "this event stream stays open and has no single answer. Use its line in api.curl.sh.",
            ),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    #[default]
    None,
    Env,
    File,
}

/// The call that signs in. A runner keeps the token its answer holds for the calls
/// behind the sign-in, and never shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInCall {
    /// The command that signs in, as `rever api call` names it.
    pub command: String,
    /// Where the token is in the answer of that command: a JSON pointer such as
    /// `/accessToken`. Left out, the runner takes the first field whose name reads
    /// as a token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl SignInCall {
    /// The call of `site` that signs in: the first write command whose last path
    /// segment says so. A login comes before a call to a token, a session or an
    /// auth. `None` when no write command of the site does.
    fn of(site: &ShelfSite) -> Option<Self> {
        /// 0 for a login, 1 for a token, a session or an auth, and `None` for the
        /// rest. Only a method that sends takes a sign-in, and only the last path
        /// segment counts, so `/login/otp/resend` and `/auth/login/forgot` are no
        /// sign-in. A path segment reads the same without its `-` and `_`.
        fn rank(endpoint: &ShelfEndpoint) -> Option<u8> {
            if !matches!(
                endpoint.command.method.to_ascii_uppercase().as_str(),
                "POST" | "PUT" | "PATCH"
            ) {
                return None;
            }
            let path = &endpoint.command.path;
            let words = path_words(path.strip_suffix('/').unwrap_or(path));
            match words.last()?.as_str() {
                "login" | "signin" | "logon" => Some(0),
                "token" | "session" | "sessions" | "auth" | "authenticate" => Some(1),
                _ => None,
            }
        }
        site.endpoints
            .iter()
            .filter_map(|endpoint| rank(endpoint).map(|rank| (rank, endpoint)))
            .min_by_key(|(rank, _)| *rank)
            .map(|(_, endpoint)| Self {
                command: endpoint.command.name.clone(),
                token: None,
            })
    }
}

/// Whether `path` signs in: its last segment is `login` or `signin`, read without
/// its `-` and `_`, so `/api/log-in/` and `/sign_in` count too. A path with a
/// query or a fragment, or with a segment that could take a request to another path
/// (see [`walks`]), never does.
pub(crate) fn is_sign_in_path(path: &str) -> bool {
    if path.contains(['?', '#']) {
        return false;
    }
    let path = path.strip_suffix('/').unwrap_or(path);
    let segments: Vec<&str> = path.split('/').collect();
    !segments.iter().any(|segment| walks(segment))
        && segments.last().is_some_and(|last| {
            !last.contains('{')
                && path_words(last)
                    .last()
                    .is_some_and(|word| matches!(word.as_str(), "login" | "signin"))
        })
}

/// Whether a path segment, or a value that fills one, could take a request to
/// another path once a server reads it: `.` or `..`, also encoded, or one that
/// holds a slash or a backslash, also encoded.
pub(crate) fn walks(segment: &str) -> bool {
    let segment = segment.to_ascii_lowercase().replace("%2e", ".");
    matches!(segment.as_str(), "." | "..")
        || segment.contains(['/', '\\'])
        || segment.contains("%2f")
        || segment.contains("%5c")
}

/// Each segment of `path` in lower case without its `-`, `_` and other marks, so
/// `/api/Sign-In` reads as `api` and `signin`.
fn path_words(path: &str) -> Vec<String> {
    path.split('/')
        .map(|segment| {
            segment
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .flat_map(char::to_lowercase)
                .collect()
        })
        .collect()
}

/// The call of `site` that hands the CSRF pair out: the read command whose path
/// has a segment that starts with `csrf` or `xsrf`, as `/api/auth/csrf` or
/// `/sanctum/csrf-cookie`. The shortest path comes first. `None` when no read
/// command of the site does.
fn csrf_call_of(site: &ShelfSite) -> Option<String> {
    fn rank(endpoint: &ShelfEndpoint) -> Option<usize> {
        if !endpoint.command.method.eq_ignore_ascii_case("GET") {
            return None;
        }
        let segments = path_words(&endpoint.command.path);
        segments
            .iter()
            .any(|segment| segment.starts_with("csrf") || segment.starts_with("xsrf"))
            .then_some(segments.len())
    }
    site.endpoints
        .iter()
        .filter_map(|endpoint| rank(endpoint).map(|rank| (rank, endpoint)))
        .min_by_key(|(rank, _)| *rank)
        .map(|(_, endpoint)| endpoint.command.name.clone())
}

/// Where a runner takes the sign-in from. The bundle names the place and never
/// holds a value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Auth {
    pub mode: AuthMode,
    /// `env` mode: a credential header name per environment variable that holds its value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<Record<String>>,
    /// `file` mode: the sign-in file, in the bundle's folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// `env` mode: for each header of `env`, whether every signed-in call of the capture
    /// had it (`every`) or only some did (`some`). A header left out, as in a bundle of an
    /// older rever, is one nothing is known of.
    #[serde(default, skip_serializing_if = "Record::is_empty")]
    pub sent: Record<SentWith>,
}

impl Auth {
    /// The sign-in from the environment for a site that was `sent` credential headers
    /// ([`credentials_sent`]): a variable for each, `REVER_API_` and the name in capitals
    /// with `_` for any other character. Of names that give one variable, the later ones get
    /// `_2`, `_3` and on. A site that was sent none needs no sign-in.
    pub fn from_env(sent: Record<Option<SentWith>>) -> Self {
        if sent.is_empty() {
            return Self::default();
        }
        let mut env: Record<String> = Record::new();
        for name in sent.keys() {
            let capitals: String = name
                .chars()
                .map(|c| match c.is_ascii_alphanumeric() {
                    true => c.to_ascii_uppercase(),
                    false => '_',
                })
                .collect();
            let first = format!("REVER_API_{capitals}");
            let mut variable = first.clone();
            let mut n = 1;
            while env.values().any(|taken| *taken == variable) {
                n += 1;
                variable = format!("{first}_{n}");
            }
            env.insert(name.clone(), variable);
        }
        Self {
            mode: AuthMode::Env,
            env: Some(env),
            file: None,
            sent: sent
                .into_iter()
                .filter_map(|(name, with)| Some((name, with?)))
                .collect(),
        }
    }

    /// The headers of `env` that went with the signed-in calls as `with` says.
    pub fn sent_with(&self, with: SentWith) -> Vec<&str> {
        let named = self.env.iter().flat_map(|env| env.keys());
        named
            .filter(|header| self.sent.get(*header) == Some(&with))
            .map(String::as_str)
            .collect()
    }
}

/// The API of one origin as data. This is the whole of a small one:
///
/// ```text
/// {
///   "version": 1, "kind": "rever-api", "generator": "rever 0.3.2",
///   "site": "api-shop-test", "title": "api.shop.test", "baseUrl": "https://api.shop.test",
///   "writes": false,
///   "auth": { "mode": "env", "env": { "cookie": "REVER_API_COOKIE" } },
///   "headers": { "user-agent": "Mozilla/5.0" },
///   "endpoints": [
///     {
///       "command": {
///         "name": "post-api-items", "desc": "Observed POST 3 time(s), last status 201.",
///         "method": "POST", "path": "/api/items", "effect": "write", "evidenceRequestIds": [],
///         "params": {},
///         "body": { "json": { "zip": { "kind": "int", "required": false } } },
///         "sessionHeaders": [], "responsePointers": []
///       },
///       "jsonTypes": { "zip": "string" },
///       "tag": "items", "calls": 3, "lastStatus": 201
///     }
///   ]
/// }
/// ```
///
/// Every key of `command` has to be there, as in a site CLI file: it is the
/// compiler's command. `auth`, `headers`, `generator` and `writes` can be left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiBundle {
    pub version: u32,
    pub kind: String,
    /// What wrote the bundle, e.g. `rever 0.3.2`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub generator: String,
    /// A short name of the site for file names, e.g. `api-shop-test`.
    pub site: String,
    /// `host[:port]`.
    pub title: String,
    /// The origin, e.g. `https://api.example.com`. No request may leave it.
    pub base_url: String,
    /// Whether write commands run. Off unless the bundle says `"writes": true`.
    #[serde(default)]
    pub writes: bool,
    #[serde(default)]
    pub auth: Auth,
    /// The call that signs in, when the site has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignInCall>,
    /// The call that hands the CSRF pair out, when the site has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csrf: Option<String>,
    /// Headers most calls of the site carried and that hold no secret.
    #[serde(default, skip_serializing_if = "Record::is_empty")]
    pub headers: Record<String>,
    /// How often the app dropped an endpoint of the site to stay within the number it keeps:
    /// more than 0 says that `endpoints` is not all the app saw.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub dropped_endpoints: u32,
    pub endpoints: Vec<ApiEndpoint>,
}

fn is_zero(count: &u32) -> bool {
    *count == 0
}

/// Why a bundle could not be read. The path comes first, since a runner is handed one.
#[derive(Debug, thiserror::Error)]
#[error("{}: {message}", path.display())]
pub struct LoadError {
    pub path: PathBuf,
    pub message: String,
}

impl ApiBundle {
    /// The bundle in `text`. `Err` says what a runner cannot take: a newer version,
    /// another kind, a command name outside `a-z`, `0-9` and `-`, or a type of a
    /// field that has no JSON body.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let bundle: Self =
            serde_json::from_str(text).map_err(|error| format!("not an API bundle: {error}"))?;
        bundle.check()?;
        Ok(bundle)
    }

    /// The bundle file at `path`, after [`Self::from_json`].
    pub fn load(path: &Path) -> Result<Self, LoadError> {
        let failed = |message: String| LoadError {
            path: path.to_owned(),
            message,
        };
        let text = std::fs::read_to_string(path)
            .map_err(|error| failed(format!("cannot read it: {error}")))?;
        Self::from_json(&text).map_err(failed)
    }

    /// The bundle of a shelf site: every endpoint without its session ids, writes
    /// off and no sign-in. `summaries` are keyed by command name. What only the
    /// exporter knows is left to it: the common headers, the sign-in mode and the
    /// generator.
    pub fn from_site(site: &ShelfSite, summaries: &Record<Summary>) -> Self {
        Self {
            version: BUNDLE_VERSION,
            kind: KIND.to_owned(),
            generator: String::new(),
            site: slug_site(&site.title),
            title: site.title.clone(),
            base_url: site.base_url.clone(),
            writes: false,
            auth: Auth::default(),
            sign_in: SignInCall::of(site),
            csrf: csrf_call_of(site),
            headers: Record::new(),
            dropped_endpoints: site.dropped,
            endpoints: site
                .endpoints
                .iter()
                .map(|endpoint| ApiEndpoint {
                    command: CliCommand {
                        evidence_request_ids: Vec::new(),
                        ..endpoint.command.clone()
                    },
                    // The compiler keeps the JSON type the capture held as the kind of
                    // each body field, so the bundle states it for every one that has one.
                    json_types: json_types(&endpoint.command),
                    tag: endpoint.tag.clone(),
                    calls: endpoint.calls,
                    last_status: endpoint.last_status,
                    summary: summaries.get(endpoint.command.name.as_str()).cloned(),
                })
                .collect(),
        }
    }

    /// [`Self::from_site`] with an `env` sign-in for each credential header the
    /// `calls` to the site's origin sent. A site no call sent one to needs no sign-in.
    pub fn from_capture(site: &ShelfSite, calls: &[CapturedCall]) -> Self {
        let to_site = |call: &&CapturedCall| {
            Url::parse(&call.url)
                .is_ok_and(|url| url.origin().ascii_serialization() == site.base_url)
        };
        let sent = calls
            .iter()
            .filter(to_site)
            .map(|call| (call.status, call.request_headers.iter().flatten()));
        Self {
            auth: Auth::from_env(credentials_sent(sent)),
            ..Self::from_site(site, &Record::new())
        }
    }

    /// Whether `command` is the call that signs in, whose token a runner keeps.
    pub fn is_sign_in(&self, command: &CliCommand) -> bool {
        self.sign_in
            .as_ref()
            .is_some_and(|sign_in| sign_in.command == command.name)
    }

    /// Whether `command` runs while writes are off: only the sign-in, and only when
    /// it is a POST to a sign-in path (see [`is_sign_in_path`]). A PUT, a PATCH, a
    /// call behind a login such as `/login/otp/resend`, or a call to a session, an
    /// auth or a token follows `writes`.
    pub fn runs_with_writes_off(&self, command: &CliCommand) -> bool {
        self.is_sign_in(command)
            && command.method.eq_ignore_ascii_case("POST")
            && is_sign_in_path(&command.path)
    }

    /// The endpoint whose command is named `command`, as `rever api call` names it.
    pub fn endpoint(&self, command: &str) -> Option<&ApiEndpoint> {
        self.endpoints
            .iter()
            .find(|endpoint| endpoint.command.name == command)
    }

    fn check(&self) -> Result<(), String> {
        if self.version > BUNDLE_VERSION {
            return Err(format!(
                "version {} is newer than the {BUNDLE_VERSION} this rever reads",
                self.version
            ));
        }
        if self.kind != KIND {
            return Err(format!("kind {} is not \"{KIND}\"", self.kind));
        }
        let http =
            Url::parse(&self.base_url).is_ok_and(|url| matches!(url.scheme(), "http" | "https"));
        if !http {
            return Err(format!(
                "baseUrl \"{}\" is not an http or https address",
                self.base_url
            ));
        }
        match self.auth.mode {
            AuthMode::Env if self.auth.env.as_ref().is_none_or(Record::is_empty) => {
                return Err(
                    "auth.mode env needs auth.env with a credential header per environment variable"
                        .to_owned(),
                );
            }
            AuthMode::File if self.auth.file.as_deref().is_none_or(str::is_empty) => {
                return Err(
                    "auth.mode file needs auth.file with the name of the sign-in file".to_owned(),
                );
            }
            _ => {}
        }
        if let Some(sign_in) = &self.sign_in
            && self.endpoint(&sign_in.command).is_none()
        {
            return Err(format!(
                "the sign-in names the command {:?}, which the bundle does not have",
                sign_in.command
            ));
        }
        if let Some(csrf) = &self.csrf
            && self.endpoint(csrf).is_none()
        {
            return Err(format!(
                "the csrf names the command {csrf:?}, which the bundle does not have"
            ));
        }
        let mut names = BTreeSet::new();
        for endpoint in &self.endpoints {
            let name = endpoint.command.name.as_str();
            let plain = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !plain {
                return Err(format!(
                    "command \"{name}\" has characters outside a-z and 0-9 and -"
                ));
            }
            if !names.insert(name) {
                return Err(format!("command \"{name}\" is listed twice"));
            }
            let body = endpoint
                .command
                .body
                .as_ref()
                .and_then(|body| body.json.as_ref());
            for field in endpoint.json_types.keys() {
                if !body.is_some_and(|fields| fields.contains_key(field)) {
                    return Err(format!(
                        "the jsonTypes entry \"{field}\" is not a JSON body field of \"{name}\""
                    ));
                }
            }
        }
        Ok(())
    }
}

/// The JSON type of each JSON body field of `command` that was seen with one, from the
/// kind the compiler gave it off the capture.
fn json_types(command: &CliCommand) -> Record<JsonType> {
    command
        .body
        .as_ref()
        .and_then(|body| body.json.as_ref())
        .into_iter()
        .flatten()
        .filter(|(_, param)| param.has_one_type())
        .map(|(name, param)| (name.clone(), JsonType::of(param.kind)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folder::Export;
    use rever_cli_spec::shelf::Shelf;
    use rstest::rstest;
    use serde_json::{Value, json};

    use crate::test_support::BUNDLE;

    fn bundle() -> ApiBundle {
        ApiBundle::from_json(BUNDLE).expect("the fixture is a bundle")
    }

    /// The fixture with `edit` applied.
    fn edited(edit: impl FnOnce(&mut Value)) -> String {
        let mut value: Value = serde_json::from_str(BUNDLE).expect("the fixture is JSON");
        edit(&mut value);
        value.to_string()
    }

    fn rejected(text: &str) -> String {
        ApiBundle::from_json(text).expect_err("the bundle is rejected")
    }

    fn shelf_site() -> ShelfSite {
        let mut shelf = Shelf::default();
        let mut post = CapturedCall {
            request_id: "1".to_owned(),
            method: "POST".to_owned(),
            url: "https://a.test/todos/7?draft=true".to_owned(),
            resource_type: Some("XHR".to_owned()),
            status: Some(200),
            request_headers: Some(
                [("Cookie".to_owned(), "sid=SECRET".to_owned())]
                    .into_iter()
                    .collect(),
            ),
            request_post_data: Some(r#"{"title":"SECRET-NOTE"}"#.to_owned()),
            ..CapturedCall::default()
        };
        shelf.ingest(std::slice::from_ref(&post), 1_000);
        post.request_id = "2".to_owned();
        post.url = "https://a.test/todos/8".to_owned();
        shelf.ingest(
            &[
                post,
                CapturedCall {
                    request_id: "3".to_owned(),
                    method: "GET".to_owned(),
                    url: "https://a.test/items".to_owned(),
                    resource_type: Some("XHR".to_owned()),
                    status: Some(200),
                    ..CapturedCall::default()
                },
            ],
            2_000,
        );
        shelf.sites()[0].clone()
    }

    /// The bundle of a site that saw `calls` (method and path), with no sign-in sent.
    fn site_bundle(calls: &[(&str, &str)]) -> ApiBundle {
        let mut shelf = Shelf::default();
        let calls: Vec<CapturedCall> = calls
            .iter()
            .enumerate()
            .map(|(n, (method, path))| CapturedCall {
                request_id: format!("r{n}"),
                method: (*method).to_owned(),
                url: format!("https://a.test{path}"),
                resource_type: Some("XHR".to_owned()),
                status: Some(200),
                ..CapturedCall::default()
            })
            .collect();
        shelf.ingest(&calls, 1_000);
        ApiBundle::from_capture(&shelf.sites()[0].clone(), &[])
    }

    /// The command a bundle names as its sign-in.
    fn sign_in(bundle: &ApiBundle) -> Option<String> {
        bundle
            .sign_in
            .as_ref()
            .map(|sign_in| sign_in.command.clone())
    }

    /// A GET of `url` that carries `headers` and answered 200.
    fn sent(headers: &[(&str, &str)], url: &str) -> CapturedCall {
        CapturedCall {
            request_id: url.to_owned(),
            method: "GET".to_owned(),
            url: url.to_owned(),
            status: Some(200),
            request_headers: Some(
                headers
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
            ),
            ..CapturedCall::default()
        }
    }

    mod sign_in {
        use super::*;

        #[test]
        fn a_site_with_a_login_call_names_it_as_the_sign_in() {
            let bundle = site_bundle(&[("POST", "/api/auth/login"), ("GET", "/api/auth/me")]);
            assert_eq!(
                bundle.sign_in,
                Some(SignInCall {
                    command: "post-api-auth-login".to_owned(),
                    token: None,
                })
            );
        }

        #[test]
        fn a_site_with_a_token_call_names_it_as_the_sign_in() {
            let bundle = site_bundle(&[("POST", "/oauth/token"), ("GET", "/api/me")]);
            assert_eq!(sign_in(&bundle).as_deref(), Some("post-oauth-token"));
        }

        #[test]
        fn a_login_call_comes_before_a_token_call() {
            let bundle = site_bundle(&[("POST", "/oauth/token"), ("POST", "/api/auth/login")]);
            assert_eq!(sign_in(&bundle).as_deref(), Some("post-api-auth-login"));
        }

        #[test]
        fn only_a_login_at_the_end_of_the_path_is_the_sign_in() {
            let bundle = site_bundle(&[
                ("POST", "/api/auth/login/forgot"),
                ("POST", "/login/otp/resend"),
                ("POST", "/api/login/delete"),
                ("POST", "/api/auth/login"),
            ]);
            assert_eq!(sign_in(&bundle).as_deref(), Some("post-api-auth-login"));
            let behind = site_bundle(&[
                ("POST", "/api/auth/login/forgot"),
                ("POST", "/login/otp/resend"),
            ]);
            assert_eq!(sign_in(&behind), None);
        }

        #[test]
        fn a_read_a_refresh_and_a_sign_out_are_no_sign_in() {
            let bundle = site_bundle(&[
                ("GET", "/api/auth/login"),
                ("POST", "/api/auth/refresh"),
                ("POST", "/api/auth/logout"),
                ("GET", "/api/auth/me"),
            ]);
            assert_eq!(sign_in(&bundle), None);
        }

        #[test]
        fn a_sign_in_whose_command_the_bundle_lacks_is_refused() {
            let text = edited(|value| {
                value["signIn"] = json!({ "command": "nope" });
            });
            assert_eq!(
                rejected(&text),
                "the sign-in names the command \"nope\", which the bundle does not have"
            );
        }

        #[test]
        fn a_sign_in_round_trips_and_names_its_token_field() {
            let text = edited(|value| {
                value["signIn"] = json!({ "command": "post-api-items", "token": "/key" });
            });
            let bundle = ApiBundle::from_json(&text).expect("reads");
            assert_eq!(
                bundle.sign_in,
                Some(SignInCall {
                    command: "post-api-items".to_owned(),
                    token: Some("/key".to_owned()),
                })
            );
            assert!(
                serde_json::to_string(&bundle)
                    .expect("writes")
                    .contains("\"signIn\":{\"command\":\"post-api-items\",\"token\":\"/key\"}")
            );
        }

        #[test]
        fn a_site_names_the_call_that_hands_its_csrf_pair_out() {
            let bundle = site_bundle(&[
                ("GET", "/api/auth/csrf"),
                ("POST", "/api/auth/login"),
                ("GET", "/api/auth/me"),
            ]);
            assert_eq!(bundle.csrf.as_deref(), Some("get-api-auth-csrf"));
        }

        #[test]
        fn a_csrf_that_names_no_command_is_refused() {
            let text = edited(|value| value["csrf"] = json!("nope"));
            assert_eq!(
                rejected(&text),
                "the csrf names the command \"nope\", which the bundle does not have"
            );
        }

        #[test]
        fn a_csrf_round_trips() {
            let text = edited(|value| value["csrf"] = json!("post-api-items"));
            let bundle = ApiBundle::from_json(&text).expect("reads");
            assert_eq!(bundle.csrf.as_deref(), Some("post-api-items"));
            assert!(
                serde_json::to_string(&bundle)
                    .expect("writes")
                    .contains("\"csrf\":\"post-api-items\"")
            );
        }

        #[test]
        fn a_site_without_a_sign_in_writes_no_sign_in() {
            let bundle = site_bundle(&[("GET", "/api/items")]);
            assert!(sign_in(&bundle).is_none());
            assert!(
                !serde_json::to_string(&bundle)
                    .expect("writes")
                    .contains("signIn")
            );
        }
    }

    mod from_capture {
        use super::*;

        /// `from_capture` of the fixture site and `calls`: the sign-in as the runner
        /// reads it, or None when the bundle needs none.
        fn sign_in(calls: &[CapturedCall]) -> Option<Record<String>> {
            ApiBundle::from_capture(&shelf_site(), calls).auth.env
        }

        #[test]
        fn a_variable_is_named_for_each_credential_header_the_site_was_sent() {
            let calls = [
                sent(&[("Authorization", "Bearer one")], "https://a.test/todos/7"),
                sent(&[("X-Api-Key", "k")], "https://a.test/items"),
                sent(&[("Authorization", "Bearer two")], "https://a.test/todos/8"),
            ];
            assert_eq!(
                sign_in(&calls),
                Some(
                    [
                        (
                            "authorization".to_owned(),
                            "REVER_API_AUTHORIZATION".to_owned()
                        ),
                        ("x-api-key".to_owned(), "REVER_API_X_API_KEY".to_owned()),
                    ]
                    .into_iter()
                    .collect()
                )
            );
        }

        /// The headers the sign-in of `calls` names, each with its variable.
        fn named(calls: &[CapturedCall]) -> Vec<(String, String)> {
            sign_in(calls).into_iter().flatten().collect()
        }

        #[test]
        fn api_key_header_is_named_and_its_value_is_not_in_the_export() {
            let calls = [CapturedCall {
                method: "POST".to_owned(),
                resource_type: Some("XHR".to_owned()),
                request_post_data: Some(r#"{"title":"Hat"}"#.to_owned()),
                ..sent(
                    &[
                        ("X-Api-Key", "SECRET-1"),
                        ("X-Auth-Token", "SECRET-2"),
                        ("apikey", "SECRET-3"),
                        ("X-Tenant", "SECRET-4"),
                    ],
                    "https://a.test/todos",
                )
            }];
            let mut shelf = Shelf::default();
            shelf.ingest(&calls, 1_000);
            let files = Export::of_bundle(
                ApiBundle::from_capture(&shelf.sites()[0], &calls),
                0,
                Path::new("/exports"),
                Path::new("rever"),
                None,
            )
            .files;
            for (header, variable) in [
                ("x-api-key", "REVER_API_X_API_KEY"),
                ("x-auth-token", "REVER_API_X_AUTH_TOKEN"),
                ("apikey", "REVER_API_APIKEY"),
            ] {
                let entry = format!("\"{header}\": \"{variable}\"");
                assert!(files.api_json.contains(&entry), "{}", files.api_json);
                for text in [format!("`{header}`"), format!("`{variable}`")] {
                    assert!(files.readme.contains(&text), "{text}: {}", files.readme);
                }
            }
            for (name, text) in files.entries() {
                assert!(!text.contains("SECRET"), "{name}: {text}");
            }
        }

        #[test]
        fn a_header_sent_in_two_spellings_is_named_once_and_in_order() {
            let calls = [
                sent(&[("X-Session-Id", "s")], "https://a.test/items"),
                sent(&[("cookie", "sid=1")], "https://a.test/items"),
                sent(&[("x-session-id", "t")], "https://a.test/items"),
            ];
            let names: Vec<String> = named(&calls).into_iter().map(|(name, _)| name).collect();
            assert_eq!(names, ["cookie", "x-session-id"]);
        }

        #[test]
        fn a_header_whose_name_holds_no_word_for_a_secret_is_named_too() {
            let headers = [
                ("Ocp-Apim-Subscription-Key", "OCP_APIM_SUBSCRIPTION_KEY"),
                ("Access-Key", "ACCESS_KEY"),
                ("Session-Key", "SESSION_KEY"),
                ("X-Auth-Key", "X_AUTH_KEY"),
                ("X-Functions-Key", "X_FUNCTIONS_KEY"),
                ("X-JWT", "X_JWT"),
                ("Cookie", "COOKIE"),
                ("X-Partition-Key", ""),
            ];
            let mut expected: Vec<(String, String)> = headers
                .iter()
                .filter(|(_, variable)| !variable.is_empty())
                .map(|(name, variable)| (name.to_lowercase(), format!("REVER_API_{variable}")))
                .collect();
            expected.sort();
            let calls = [sent(
                &headers.map(|(name, _)| (name, "value")),
                "https://a.test/items",
            )];
            assert_eq!(named(&calls), expected);
        }

        /// The `auth` of the export of `calls`, as `api.json` has it.
        fn auth_of(calls: &[CapturedCall]) -> Value {
            let bundle = ApiBundle::from_capture(&shelf_site(), calls);
            serde_json::to_value(bundle).expect("writes")["auth"].take()
        }

        #[test]
        fn api_json_says_which_headers_every_signed_in_call_had() {
            let session = ("X-Session-Id", "s");
            let not_served = |status: Option<u16>| CapturedCall {
                status,
                ..sent(&[("X-Auth-Token", "t")], "https://a.test/me")
            };
            let calls = [
                sent(&[("Cookie", "sid=1"), session], "https://a.test/items"),
                sent(&[("cookie", "sid=1")], "https://a.test/todos/7"),
                // Neither a call without a sign-in is a signed-in call, nor one that was
                // refused, sent to a login or not answered.
                sent(&[], "https://a.test/public"),
                not_served(Some(401)),
                not_served(Some(302)),
                not_served(None),
            ];
            let auth = auth_of(&calls);
            // So nothing is known of the header only those had. It is named all the same.
            assert_eq!(
                auth["sent"],
                json!({ "cookie": "every", "x-session-id": "some" })
            );
            assert_eq!(auth["env"]["x-auth-token"], "REVER_API_X_AUTH_TOKEN");
            assert_eq!(auth_of(&calls[3..])["sent"], Value::Null);
            assert_eq!(auth_of(&[])["sent"], Value::Null);
        }

        #[test]
        fn headers_of_one_variable_name_get_a_variable_each() {
            let calls = [sent(
                &[("api_token", "a"), ("api.token", "b"), ("api-token", "c")],
                "https://a.test/items",
            )];
            let named = named(&calls);
            let variables: Vec<(&str, &str)> = named
                .iter()
                .map(|(name, variable)| (name.as_str(), variable.as_str()))
                .collect();
            assert_eq!(
                variables,
                [
                    ("api-token", "REVER_API_API_TOKEN"),
                    ("api.token", "REVER_API_API_TOKEN_2"),
                    ("api_token", "REVER_API_API_TOKEN_3"),
                ]
            );
        }

        #[test]
        fn a_csrf_header_a_proxy_login_and_a_strange_name_are_no_sign_in_of_the_site() {
            let calls = [sent(
                &[
                    ("X-CSRF-Token", "t"),
                    ("X-XSRF-Token", "t"),
                    ("Proxy-Authorization", "Basic x"),
                    ("x`touch y`-token", "t"),
                    ("x\ny-token", "t"),
                    ("X-Request-Id", "7"),
                    ("X-Auth-Token", ""),
                ],
                "https://a.test/items",
            )];
            assert_eq!(sign_in(&calls), None);
        }

        #[test]
        fn a_credential_sent_to_another_origin_is_not_the_sign_in() {
            let calls = [sent(&[("Cookie", "sid=1")], "https://b.test/x")];
            assert_eq!(sign_in(&calls), None);
        }

        #[test]
        fn calls_without_a_credential_need_no_sign_in() {
            let calls = [
                sent(&[], "https://a.test/items"),
                sent(&[("X-Csrf-Token", "t")], "https://a.test/todos/7"),
                sent(&[("Authorization", "")], "https://a.test/todos/8"),
            ];
            assert_eq!(sign_in(&calls), None);
        }

        #[test]
        fn no_call_needs_no_sign_in() {
            assert_eq!(sign_in(&[]), None);
        }
    }

    mod load {
        use super::*;

        #[test]
        fn a_bundle_round_trips_through_json() {
            let written = serde_json::to_string(&bundle()).expect("serializes");
            assert_eq!(
                serde_json::from_str::<ApiBundle>(&written).expect("reads back"),
                bundle()
            );
        }

        #[test]
        fn auth_headers_generator_and_writes_are_optional() {
            let text = edited(|value| {
                let object = value.as_object_mut().expect("an object");
                for key in ["auth", "headers", "generator", "writes"] {
                    object.remove(key);
                }
            });
            let bundle = ApiBundle::from_json(&text).expect("loads");
            assert_eq!(
                (
                    bundle.auth.mode,
                    bundle.headers.len(),
                    bundle.generator.as_str(),
                    bundle.writes,
                ),
                (AuthMode::None, 0, "", false)
            );
        }

        #[test]
        fn a_bundle_from_a_newer_version_is_rejected() {
            let text = edited(|value| value["version"] = json!(2));
            assert_eq!(
                rejected(&text),
                "version 2 is newer than the 1 this rever reads"
            );
        }

        #[test]
        fn a_file_of_another_kind_is_rejected() {
            let text = edited(|value| value["kind"] = json!("site-cli"));
            assert_eq!(rejected(&text), "kind site-cli is not \"rever-api\"");
        }

        #[rstest]
        #[case::ftp("ftp://api.shop.test")]
        #[case::relative("/api")]
        #[case::empty("")]
        fn a_base_url_that_is_not_http_or_https_is_rejected(#[case] base_url: &str) {
            let text = edited(|value| value["baseUrl"] = json!(base_url));
            assert_eq!(
                rejected(&text),
                format!("baseUrl \"{base_url}\" is not an http or https address")
            );
        }

        #[rstest]
        #[case::uppercase("Get_Items")]
        #[case::dot("get.items")]
        #[case::underscore("get_items")]
        #[case::space("get items")]
        #[case::slash("get/items")]
        #[case::empty("")]
        fn a_command_name_outside_lowercase_digits_and_hyphens_is_rejected(#[case] name: &str) {
            let text = edited(|value| value["endpoints"][1]["command"]["name"] = json!(name));
            assert_eq!(
                rejected(&text),
                format!("command \"{name}\" has characters outside a-z and 0-9 and -")
            );
        }

        #[test]
        fn a_command_listed_twice_is_rejected() {
            let text = edited(|value| {
                let endpoints = value["endpoints"].as_array_mut().expect("an array");
                endpoints[1] = endpoints[0].clone();
            });
            assert_eq!(
                rejected(&text),
                "command \"get-api-product-id0\" is listed twice"
            );
        }

        #[test]
        fn a_json_type_of_a_field_outside_the_json_body_is_rejected() {
            let text =
                edited(|value| value["endpoints"][1]["jsonTypes"] = json!({ "id0": "string" }));
            assert_eq!(
                rejected(&text),
                "the jsonTypes entry \"id0\" is not a JSON body field of \"post-api-items\""
            );
        }

        #[test]
        fn env_auth_without_variables_is_rejected() {
            let text = edited(|value| value["auth"] = json!({ "mode": "env" }));
            assert_eq!(
                rejected(&text),
                "auth.mode env needs auth.env with a credential header per environment variable"
            );
        }

        #[test]
        fn file_auth_without_a_file_is_rejected() {
            let text = edited(|value| value["auth"] = json!({ "mode": "file" }));
            assert_eq!(
                rejected(&text),
                "auth.mode file needs auth.file with the name of the sign-in file"
            );
        }

        #[test]
        fn a_file_that_is_not_json_says_so() {
            assert!(rejected("{").starts_with("not an API bundle: "));
        }

        #[test]
        fn load_names_the_file_it_could_not_read() {
            let error = ApiBundle::load(Path::new("/no/such/api.json")).expect_err("no file");
            assert_eq!(error.path, Path::new("/no/such/api.json"));
            assert!(
                error
                    .to_string()
                    .starts_with("/no/such/api.json: cannot read it: ")
            );
        }
    }

    mod from_site {
        use super::*;

        #[test]
        fn every_endpoint_comes_without_its_session_ids_and_with_its_summary() {
            let summaries: Record<Summary> = [(
                "post-todos-id0".to_owned(),
                Summary {
                    purpose: "Adds one to-do.".to_owned(),
                    detail: String::new(),
                },
            )]
            .into_iter()
            .collect();
            let bundle = ApiBundle::from_site(&shelf_site(), &summaries);
            let listed: Vec<(&str, &str, bool)> = bundle
                .endpoints
                .iter()
                .map(|endpoint| {
                    (
                        endpoint.command.name.as_str(),
                        endpoint.summary.as_ref().map_or("", |s| s.purpose.as_str()),
                        endpoint.command.evidence_request_ids.is_empty(),
                    )
                })
                .collect();
            assert_eq!(
                listed,
                [
                    ("post-todos-id0", "Adds one to-do.", true),
                    ("get-items", "", true)
                ]
            );
        }

        #[test]
        fn the_bundle_is_named_after_the_site_and_starts_safe() {
            let bundle = ApiBundle::from_site(&shelf_site(), &Record::new());
            assert_eq!(
                (
                    bundle.version,
                    bundle.kind.as_str(),
                    bundle.site.as_str(),
                    bundle.title.as_str(),
                    bundle.base_url.as_str(),
                    bundle.writes,
                    bundle.auth,
                ),
                (
                    1,
                    "rever-api",
                    "a-test",
                    "a.test",
                    "https://a.test",
                    false,
                    Auth::default(),
                )
            );
        }

        #[test]
        fn nested_json_types_survive_a_round_trip_without_captured_values() {
            let mut shelf = Shelf::default();
            shelf.ingest(
                &[CapturedCall {
                    request_id: "1".to_owned(),
                    method: "POST".to_owned(),
                    url: "https://a.test/orders".to_owned(),
                    resource_type: Some("XHR".to_owned()),
                    status: Some(200),
                    request_post_data: Some(
                        r#"{"tags":["private"],"details":{"hidden":1},"label":"[]"}"#.to_owned(),
                    ),
                    ..CapturedCall::default()
                }],
                1000,
            );
            let bundle = ApiBundle::from_site(&shelf.sites()[0], &Record::new());
            let encoded = serde_json::to_string(&bundle).expect("bundle");
            assert!(!encoded.contains("private") && !encoded.contains("hidden"));
            let loaded = ApiBundle::from_json(&encoded).expect("loads");
            let types = &loaded.endpoints[0].json_types;
            assert_eq!(types["tags"], JsonType::Array);
            assert_eq!(types["details"], JsonType::Object);
            assert_eq!(types["label"], JsonType::String);
        }

        #[test]
        fn json_types_hold_the_captured_type_of_every_body_field() {
            let mut shelf = Shelf::default();
            shelf.ingest(
                &[CapturedCall {
                    request_id: "1".to_owned(),
                    method: "POST".to_owned(),
                    url: "https://a.test/orders".to_owned(),
                    resource_type: Some("XHR".to_owned()),
                    status: Some(200),
                    request_post_data: Some(
                        r#"{"zip":"01234","count":7,"price":2.5,"done":true}"#.to_owned(),
                    ),
                    ..CapturedCall::default()
                }],
                1_000,
            );
            let bundle = ApiBundle::from_site(&shelf.sites()[0], &Record::new());
            let types: Vec<(&str, JsonType)> = bundle.endpoints[0]
                .json_types
                .iter()
                .map(|(name, kind)| (name.as_str(), *kind))
                .collect();
            assert_eq!(
                types,
                [
                    ("zip", JsonType::String),
                    ("count", JsonType::Number),
                    ("price", JsonType::Number),
                    ("done", JsonType::Bool),
                ]
            );
        }

        #[test]
        fn no_captured_value_reaches_the_bundle() {
            let bundle = ApiBundle::from_site(&shelf_site(), &Record::new());
            let json = serde_json::to_string(&bundle).expect("serializes");
            assert!(!json.contains("SECRET"), "{json}");
        }
    }
}
