//! The API bundle (`api.json`): the commands of one site as data. It is the one
//! file the CLI runner and the MCP server read, and what the report's CLI and MCP
//! sections describe. Pure data and pure functions, except for [`ApiBundle::load`].

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use rever_cli_spec::cli_spec::{
    CapturedCall, CliCommand, CliEffect, CliParamKind, Record, slug_site,
};
use rever_cli_spec::shelf::{ShelfEndpoint, ShelfSite};
use rever_cli_spec::tool_spec::{input_schema, tool_names};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

/// The bundle version this rever reads. A bundle with a greater `version` is refused.
pub const BUNDLE_VERSION: u32 = 1;
pub const KIND: &str = "rever-api";
/// The most endpoints served as tools. Past it the ones with fewer calls stay in
/// the bundle and out of the tool list, which costs the client its context.
pub const MAX_TOOLS: usize = 64;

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
/// The most characters of one line of a model-written summary.
const SUMMARY_LINE_MAX: usize = 200;

/// The entries of [`CREDENTIALS`] whose header a call to `origin` sent. A call to
/// another origin says nothing about the sign-in of this one.
fn credentials_sent(calls: &[CapturedCall], origin: &str) -> Vec<(&'static str, &'static str)> {
    let to_site = |call: &CapturedCall| {
        Url::parse(&call.url).is_ok_and(|url| url.origin().ascii_serialization() == origin)
    };
    CREDENTIALS
        .iter()
        .copied()
        .filter(|(name, _)| {
            calls.iter().filter(|call| to_site(call)).any(|call| {
                call.request_headers
                    .iter()
                    .flatten()
                    .any(|(key, value)| key.eq_ignore_ascii_case(name) && !value.is_empty())
            })
        })
        .collect()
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
        }
    }

    /// The type a flag goes out as: the one the bundle states, or else the one its
    /// kind says. The compiler keeps the captured JSON type as that kind.
    pub fn of(captured: Option<Self>, kind: CliParamKind) -> Self {
        captured.unwrap_or(match kind {
            CliParamKind::String => Self::String,
            CliParamKind::Int => Self::Number,
            CliParamKind::Bool => Self::Bool,
            CliParamKind::Object => Self::Object,
            CliParamKind::Array => Self::Array,
        })
    }
}

/// What a model wrote about an endpoint. It is text a tool description carries, so
/// it is cut to one line before it is shown.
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
    /// The JSON type each captured body field had. A field left out, as in a bundle
    /// edited by hand, takes the type its `kind` says.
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
}

/// The credential headers a sign-in carries, each with the environment variable a
/// runner reads it from when the export does not carry its value.
// shortcut: a second copy of `CREDENTIALS` in the app's `scan_report`, which the app's
// own export reads. Share one when that module can read this crate's table.
pub const CREDENTIALS: [(&str, &str); 3] = [
    ("cookie", "REVER_API_COOKIE"),
    ("authorization", "REVER_API_AUTHORIZATION"),
    ("x-api-key", "REVER_API_X_API_KEY"),
];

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
    pub endpoints: Vec<ApiEndpoint>,
}

/// Why a bundle could not be read. The path comes first, since a runner is handed one.
#[derive(Debug, thiserror::Error)]
#[error("{}: {message}", path.display())]
pub struct LoadError {
    pub path: PathBuf,
    pub message: String,
}

/// One endpoint as an agent sees it: a row of `tools/list` and of the report's MCP table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    /// The MCP `inputSchema` of the tool's arguments.
    pub input_schema: Value,
    pub read_only: bool,
    /// Where the endpoint is in [`ApiBundle::endpoints`].
    pub endpoint: usize,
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
            endpoints: site
                .endpoints
                .iter()
                .map(|endpoint| ApiEndpoint {
                    command: CliCommand {
                        evidence_request_ids: Vec::new(),
                        ..endpoint.command.clone()
                    },
                    // The compiler keeps the JSON type the capture held as the kind of
                    // each body field, so the bundle states it for every one.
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
        let mut bundle = Self::from_site(site, &Record::new());
        let sent = credentials_sent(calls, &site.base_url);
        if !sent.is_empty() {
            bundle.auth = Auth {
                mode: AuthMode::Env,
                env: Some(
                    sent.into_iter()
                        .map(|(name, variable)| (name.to_owned(), variable.to_owned()))
                        .collect(),
                ),
                file: None,
            };
        }
        bundle
    }

    /// The endpoints served as tools: the [`MAX_TOOLS`] the pages called, most called
    /// first, with what the sweep could have sent ([`swept`]) last, in bundle order
    /// as the report lists them. A tool is named after its command cut
    /// to 64 characters, and names come from the whole list of endpoints, so an
    /// endpoint keeps its name whether or not the cap leaves it out. A card that
    /// shows a tool name has to list the endpoints in bundle order too.
    pub fn tools(&self) -> Vec<ToolSpec> {
        let names = tool_names(self.endpoints.iter().map(|endpoint| &endpoint.command));
        let mut listed: Vec<usize> = (0..self.endpoints.len()).collect();
        // A stable sort, so endpoints seen as often keep the bundle order.
        listed.sort_by_key(|&index| {
            let endpoint = &self.endpoints[index];
            (swept(&endpoint.command), std::cmp::Reverse(endpoint.calls))
        });
        listed.truncate(MAX_TOOLS);
        listed.sort_unstable();
        listed
            .into_iter()
            .map(|index| ToolSpec::of(&self.endpoints[index], &names[index], self, index))
            .collect()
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

impl ToolSpec {
    fn of(endpoint: &ApiEndpoint, name: &str, bundle: &ApiBundle, index: usize) -> Self {
        Self {
            name: name.to_owned(),
            description: describe(
                endpoint,
                bundle.writes,
                bundle.is_sign_in(&endpoint.command)
                    && (bundle.writes || bundle.runs_with_writes_off(&endpoint.command)),
                bundle.csrf.as_deref() == Some(endpoint.command.name.as_str()),
            ),
            input_schema: input_schema_of(endpoint),
            read_only: endpoint.command.effect == CliEffect::Read,
            endpoint: index,
        }
    }
}

/// What the tool of the sign-in call says in the place of the effect.
const SIGNS_IN: &str = "Signs in. The calls behind the sign-in carry its token.";

/// What the tool of the call that hands the CSRF pair out says in the place of the
/// effect.
const HANDS_OUT_CSRF: &str =
    "Hands the CSRF token out. The runner calls it before a call that needs it.";

/// The summary when there is one and the compiler's line when there is none, then
/// the effect and the request. The sign-in call says that it signs in, and the
/// call that hands the CSRF pair out says that.
fn describe(endpoint: &ApiEndpoint, writes: bool, sign_in: bool, csrf: bool) -> String {
    let command = &endpoint.command;
    let mut parts: Vec<String> = endpoint
        .summary
        .iter()
        .flat_map(|summary| [&summary.purpose, &summary.detail])
        .filter_map(|line| sentence(one_line(line)))
        .collect();
    if parts.is_empty() {
        parts.push(command.desc.clone());
    }
    parts.push(match (sign_in, csrf) {
        (true, _) => SIGNS_IN.to_owned(),
        (false, true) => HANDS_OUT_CSRF.to_owned(),
        (false, false) => effect_note(command.effect, writes).to_owned(),
    });
    parts.push(format!("{} {}.", command.method, command.path));
    parts.join(" ")
}

/// `text` as one line: no control characters and at most [`SUMMARY_LINE_MAX`]
/// characters. A summary is model-written text that reaches a tool description.
fn one_line(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(SUMMARY_LINE_MAX)
        .collect()
}

/// The line with a full stop when it has none, or None when it is empty.
fn sentence(line: String) -> Option<String> {
    if line.is_empty() {
        None
    } else if line.ends_with('.') {
        Some(line)
    } else {
        Some(format!("{line}."))
    }
}

/// The JSON type of each JSON body field of `command`, from the kind the compiler
/// gave it off the capture.
fn json_types(command: &CliCommand) -> Record<JsonType> {
    command
        .body
        .as_ref()
        .and_then(|body| body.json.as_ref())
        .into_iter()
        .flatten()
        .map(|(name, param)| (name.clone(), JsonType::of(None, param.kind)))
        .collect()
}

/// What a call of the endpoint does, and whether the bundle lets it.
fn effect_note(effect: CliEffect, writes: bool) -> &'static str {
    match (effect, writes) {
        (CliEffect::Read, _) => "Read.",
        (CliEffect::Write, true) => "Write.",
        (CliEffect::Write, false) => "Write. Off until writes are enabled.",
        (CliEffect::Unknown, true) => "Effect unknown.",
        (CliEffect::Unknown, false) => "Effect unknown. Off until writes are enabled.",
    }
}

/// [`input_schema`] with a JSON flag typed by the type the capture held when the
/// bundle knows it.
fn input_schema_of(endpoint: &ApiEndpoint) -> Value {
    let mut schema = input_schema(&endpoint.command);
    if let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        for (field, kind) in &endpoint.json_types {
            if let Some(property) = properties.get_mut(field) {
                property["type"] = json!(kind.schema_type());
                // Some MCP clients refuse an array schema without `items`.
                match kind {
                    JsonType::Array => property["items"] = json!({}),
                    _ => {
                        if let Some(property) = property.as_object_mut() {
                            property.remove("items");
                        }
                    }
                }
            }
        }
    }
    schema
}

#[cfg(test)]
mod tests {
    use super::*;
    use rever_cli_spec::cli_spec::CliParam;
    use rever_cli_spec::shelf::Shelf;
    use rstest::rstest;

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

    /// The fixture with `count` read endpoints named `get-r<n>`, the nth one seen `calls(n)` times.
    fn bundle_of(count: usize, calls: impl Fn(usize) -> u32) -> ApiBundle {
        let mut bundle = bundle();
        let template = bundle.endpoints[0].clone();
        bundle.endpoints = (0..count)
            .map(|n| ApiEndpoint {
                command: CliCommand {
                    name: format!("get-r{n}"),
                    ..template.command.clone()
                },
                calls: calls(n),
                ..template.clone()
            })
            .collect();
        bundle
    }

    fn names(tools: &[ToolSpec]) -> Vec<&str> {
        tools.iter().map(|tool| tool.name.as_str()).collect()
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
        fn nested_json_types_reach_the_tool_schema_without_captured_values() {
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
            let schema = input_schema_of(&loaded.endpoints[0]);
            assert_eq!(schema["properties"]["tags"]["type"], "array");
            assert_eq!(schema["properties"]["tags"]["items"], json!({}));
            assert_eq!(schema["properties"]["details"]["type"], "object");
            assert!(schema["properties"]["details"].get("items").is_none());
            assert_eq!(schema["properties"]["label"]["type"], "string");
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

    mod tools {
        use super::*;

        #[test]
        fn a_tool_is_named_after_its_command_in_bundle_order() {
            assert_eq!(
                names(&bundle().tools()),
                ["get-api-product-id0", "post-api-items"]
            );
        }

        #[test]
        fn a_tool_description_joins_the_summary_the_effect_and_the_request() {
            assert_eq!(
                bundle().tools()[0].description,
                "Fetches one product by id. Every request carries a sig query. Read. GET /api/product/{id0}."
            );
        }

        #[test]
        fn a_tool_without_a_summary_is_described_by_the_compiler() {
            assert_eq!(
                bundle().tools()[1].description,
                "Observed POST 3 time(s), last status 201. Write. Off until writes are enabled. POST /api/items."
            );
        }

        #[test]
        fn the_tool_of_the_csrf_call_says_what_it_hands_out() {
            let text = edited(|value| value["csrf"] = json!("get-api-product-id0"));
            let tool = &ApiBundle::from_json(&text).expect("loads").tools()[0];
            assert_eq!(
                tool.description,
                "Fetches one product by id. Every request carries a sig query. Hands the CSRF token out. The runner calls it before a call that needs it. GET /api/product/{id0}."
            );
        }

        #[test]
        fn the_tool_of_the_sign_in_call_says_it_signs_in() {
            // Writes off: a POST to a login is the one write that runs.
            let text = edited(|value| {
                value["signIn"] = json!({ "command": "post-api-items" });
                value["endpoints"][1]["command"]["path"] = json!("/api/login");
            });
            let tool = &ApiBundle::from_json(&text).expect("loads").tools()[1];
            assert_eq!(
                (tool.read_only, tool.description.as_str()),
                (
                    false,
                    "Observed POST 3 time(s), last status 201. Signs in. The calls behind the sign-in carry its token. POST /api/login."
                )
            );
        }

        #[test]
        fn a_sign_in_held_while_writes_are_off_is_described_as_held() {
            // Writes off and a sign-in that is not a POST to a login: the gate holds it.
            let text = edited(|value| {
                value["signIn"] = json!({ "command": "post-api-items" });
                value["endpoints"][1]["command"]["path"] = json!("/api/session");
            });
            let tool = &ApiBundle::from_json(&text).expect("loads").tools()[1];
            assert!(
                !tool.description.contains("Signs in."),
                "{}",
                tool.description
            );
        }

        #[test]
        fn a_write_tool_is_described_as_one_once_writes_are_enabled() {
            let text = edited(|value| value["writes"] = json!(true));
            assert!(
                ApiBundle::from_json(&text).expect("loads").tools()[1]
                    .description
                    .ends_with("Write. POST /api/items.")
            );
        }

        #[test]
        fn an_endpoint_of_unknown_effect_is_held_like_a_write() {
            let text =
                edited(|value| value["endpoints"][1]["command"]["effect"] = json!("unknown"));
            let tool = &ApiBundle::from_json(&text).expect("loads").tools()[1];
            assert_eq!(
                (tool.read_only, tool.description.as_str()),
                (
                    false,
                    "Observed POST 3 time(s), last status 201. Effect unknown. Off until writes are enabled. POST /api/items."
                )
            );
        }

        #[test]
        fn a_summary_is_cut_to_one_line_of_at_most_200_characters() {
            let text = edited(|value| {
                value["endpoints"][0]["summary"] = json!({
                    "purpose": "First line.\nSecond\u{7} line",
                    "detail": format!("{}.", "y".repeat(250)),
                });
            });
            assert_eq!(
                ApiBundle::from_json(&text).expect("loads").tools()[0].description,
                format!(
                    "First line. Second line. {}. Read. GET /api/product/{{id0}}.",
                    "y".repeat(200)
                )
            );
        }

        #[test]
        fn a_json_flag_is_typed_by_its_captured_type_and_by_its_kind_without_one() {
            let properties = &bundle().tools()[1].input_schema["properties"];
            // The compiler reads "01234" as an int off its text. The capture says string.
            assert_eq!(properties["zip"]["type"], json!("string"));
            assert_eq!(properties["count"]["type"], json!("number"));
            assert_eq!(properties["done"]["type"], json!("boolean"));
            assert_eq!(properties["title"]["type"], json!("string"));
        }

        #[test]
        fn a_path_flag_stays_a_required_string() {
            let schema = &bundle().tools()[0].input_schema;
            assert_eq!(
                (
                    schema["required"].clone(),
                    schema["properties"]["id0"]["type"].clone(),
                ),
                (json!(["id0"]), json!("string"))
            );
        }

        #[test]
        fn only_a_read_is_read_only() {
            let reads: Vec<bool> = bundle().tools().iter().map(|tool| tool.read_only).collect();
            assert_eq!(reads, [true, false]);
        }

        #[test]
        fn the_64_endpoints_with_the_most_calls_become_tools() {
            let tools = bundle_of(100, |n| n as u32).tools();
            let first = tools.first().map(|tool| tool.name.as_str());
            let last = tools.last().map(|tool| tool.name.as_str());
            assert_eq!(
                (tools.len(), first, last),
                (64, Some("get-r36"), Some("get-r99"))
            );
        }

        #[test]
        fn a_page_call_is_a_tool_before_busier_paths_of_the_sweep() {
            let mut bundle = bundle_of(65, |n| if n == 64 { 1 } else { 3 });
            for (n, endpoint) in bundle.endpoints.iter_mut().enumerate().take(64) {
                endpoint.command.path = format!("/__rever_absent_z{n}z");
                endpoint.command.query = Record::new();
                endpoint.command.body = None;
            }
            let tools = bundle.tools();
            assert!(names(&tools).contains(&"get-r64"), "{:?}", names(&tools));
        }

        #[test]
        fn a_sweep_path_called_with_a_query_is_not_swept() {
            let mut command = bundle().endpoints[0].command.clone();
            command.method = "GET".to_owned();
            command.path = "/status".to_owned();
            command.body = None;
            command.query = Record::new();
            let bare = swept(&command);
            let param = CliParam {
                kind: CliParamKind::String,
                required: false,
            };
            command.query.insert("q".to_owned(), param);
            assert_eq!((bare, swept(&command)), (true, false));
        }

        #[test]
        fn tools_keep_the_bundle_order_however_the_calls_are_spread() {
            assert_eq!(
                names(&bundle_of(3, |n| [5, 9, 1][n]).tools()),
                ["get-r0", "get-r1", "get-r2"]
            );
        }

        #[test]
        fn a_tool_keeps_its_name_whether_or_not_the_cap_leaves_its_neighbor_out() {
            // Two commands that are the same name once cut to 64 characters. The
            // one listed first is seen least and left out; the kept one is still
            // the second of the pair, so its name keeps the clash mark.
            let tail = "z".repeat(70);
            let mut bundle = bundle_of(63, |_| 10);
            let template = bundle.endpoints[0].clone();
            for (last, calls) in [("x", 1), ("y", 2)] {
                bundle.endpoints.push(ApiEndpoint {
                    command: CliCommand {
                        name: format!("get-{tail}{last}"),
                        ..template.command.clone()
                    },
                    calls,
                    ..template.clone()
                });
            }
            let tools = bundle.tools();
            let kept = format!("get-{}-x", "z".repeat(58));
            assert_eq!(
                (tools.len(), tools.last().map(|tool| tool.name.as_str())),
                (64, Some(kept.as_str()))
            );
        }
    }
}
