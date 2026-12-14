//! The call core: a bundle, an endpoint and flag values become one request, and
//! the answer becomes the text a tool or a command prints. Nothing here opens a
//! connection: the request goes through a [`Transport`].

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rever_cli_spec::cli_spec::{
    CliCommand, CliEffect, OUTCOME_UNKNOWN, Record, WRITES_DISABLED, build_cli_request,
    command_flag_names, run_gate, scrub_secrets,
};
use serde::Deserialize;
use serde_json::{Map, Value};
use url::Url;

use crate::bundle::{ApiBundle, ApiEndpoint, Auth, AuthMode, JsonType, LoadError};

/// How long one request may take.
pub const TIMEOUT: Duration = Duration::from_secs(15);
/// The most bytes of a body a result carries.
pub const BODY_MAX: usize = 64 * 1024;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One request to the site, ready for the transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

/// What the transport answered. `status` is 0 when nothing arrived, and `error`
/// then says why.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub body: String,
    pub error: Option<String>,
}

/// Sends one request. The call core has run the write gate and the origin check
/// before it asks.
pub trait Transport: Send + Sync {
    fn send<'a>(&'a self, request: &'a Request) -> BoxFuture<'a, Reply>;
}

/// Why a call did not answer.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    /// No endpoint of the bundle has the command name. The bundle's names follow.
    #[error("unknown command {0:?}. The bundle has {1}.")]
    UnknownCommand(String, String),
    #[error("{}. Set \"writes\": true in the bundle to allow it.", WRITES_DISABLED)]
    WritesDisabled,
    #[error("missing {0}")]
    Missing(String),
    /// The flag, then the flags the command takes.
    #[error("unknown flag {0:?}. This command takes {1}.")]
    UnknownFlag(String, String),
    #[error("{0} must be a number.")]
    NotANumber(String),
    #[error("{0} must be true or false.")]
    NotABool(String),
    #[error("{0} is not a string or a number or true or false.")]
    NotScalar(String),
    /// The URL the request would go to.
    #[error("the request to {0} leaves the origin of the bundle")]
    OutsideOrigin(String),
    /// The request builder refused the command, with its own message.
    #[error("{0}")]
    Refused(String),
    /// The site, then the variables to set.
    #[error(
        "No sign-in for {0}. Set {1} in the environment or export the bundle again with your sign-in included."
    )]
    NoSignIn(String, String),
    /// The request was not answered. A read can be sent again.
    #[error("{0}")]
    SendFailed(String),
    #[error(
        "{}. The request was sent and no answer came back. Check whether it arrived before you send it again.",
        OUTCOME_UNKNOWN
    )]
    OutcomeUnknown,
}

/// The sign-in the requests carry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Credentials {
    /// `auth.mode` is `none`.
    #[default]
    None,
    /// A credential header and its value.
    Headers(Record<String>),
    /// `auth.mode` is `env` and a variable is not set: their names.
    Missing(Vec<String>),
}

/// Runs the endpoints of one bundle.
pub struct Runner {
    bundle: ApiBundle,
    credentials: Credentials,
    transport: Arc<dyn Transport>,
}

impl Runner {
    /// A runner of `bundle` that takes its sign-in from `credentials` and sends through `transport`.
    pub fn new(bundle: ApiBundle, credentials: Credentials, transport: Arc<dyn Transport>) -> Self {
        Self {
            bundle,
            credentials,
            transport,
        }
    }

    /// The bundle the runner serves.
    pub fn bundle(&self) -> &ApiBundle {
        &self.bundle
    }

    /// The endpoint named `command`, as `rever api call` names it.
    pub fn command(&self, command: &str) -> Result<&ApiEndpoint, CallError> {
        self.bundle.endpoint(command).ok_or_else(|| {
            let names: Vec<&str> = self
                .bundle
                .endpoints
                .iter()
                .map(|endpoint| endpoint.command.name.as_str())
                .collect();
            CallError::UnknownCommand(command.to_owned(), names.join(" "))
        })
    }

    /// The request a call of `endpoint` sends with `flags`. Nothing leaves this
    /// function: `Err` is a refusal, and nothing was sent.
    pub fn plan(
        &self,
        endpoint: &ApiEndpoint,
        flags: &Record<String>,
    ) -> Result<Request, CallError> {
        let command = &endpoint.command;
        if run_gate(command.effect, self.bundle.writes).is_some() {
            return Err(CallError::WritesDisabled);
        }
        let known = command_flag_names(command);
        if let Some(name) = flags.keys().find(|name| !known.contains(&name.as_str())) {
            return Err(CallError::UnknownFlag(name.clone(), known.join(" ")));
        }
        let built =
            build_cli_request(&self.bundle.base_url, command, flags).map_err(
                |error| match error.strip_prefix("missing ") {
                    Some(name) => CallError::Missing(name.to_owned()),
                    None => CallError::Refused(error),
                },
            )?;
        // A path edited by hand must not send the sign-in to another host.
        if !same_origin(&built.url, &self.bundle.base_url) {
            return Err(CallError::OutsideOrigin(built.url));
        }
        // The request builder types a JSON field off its text. The body is made
        // here instead, at the type the capture held.
        let json = json_body(endpoint, flags)?;
        let mut headers: Vec<(String, String)> = self
            .bundle
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        // The fixed XHR mark and the header flags given.
        headers.extend(built.headers);
        let is_json = json.is_some();
        let body = json.or(built.body);
        if body.is_some() {
            let content_type = if is_json {
                "application/json"
            } else {
                "application/x-www-form-urlencoded"
            };
            headers.push(("content-type".to_owned(), content_type.to_owned()));
        }
        headers.extend(self.sign_in(command)?);
        Ok(Request {
            url: built.url,
            method: built.method,
            headers,
            body,
        })
    }

    /// Plans, sends, and answers `HTTP <status>`, the body and the notes. `Err`
    /// says why nothing is answered.
    pub async fn call(
        &self,
        endpoint: &ApiEndpoint,
        flags: &Record<String>,
    ) -> Result<String, CallError> {
        let request = self.plan(endpoint, flags)?;
        present(
            self.transport.send(&request).await,
            endpoint.command.effect,
            &self.bundle.auth,
        )
    }

    /// The sign-in of a request to `command`: every credential and the session
    /// headers the command lists.
    fn sign_in(&self, command: &CliCommand) -> Result<Vec<(String, String)>, CallError> {
        Ok(match &self.credentials {
            Credentials::None => Vec::new(),
            Credentials::Headers(found) => found
                .iter()
                .filter(|(name, _)| !session_header(name) || command.session_headers.contains(name))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
            Credentials::Missing(variables) => {
                return Err(CallError::NoSignIn(
                    self.bundle.title.clone(),
                    variables.join(" and "),
                ));
            }
        })
    }
}

/// The flag values of a tool call's `arguments`. A string, a number and a bool keep
/// their text; anything else is refused.
pub fn flags(arguments: &Map<String, Value>) -> Result<Record<String>, CallError> {
    flags_for(arguments, None)
}

/// Only JSON body fields declared as objects or arrays accept structured input.
pub(crate) fn flags_for(
    arguments: &Map<String, Value>,
    endpoint: Option<&ApiEndpoint>,
) -> Result<Record<String>, CallError> {
    arguments
        .iter()
        .map(|(name, value)| {
            let kind = endpoint.and_then(|endpoint| {
                let param = endpoint.command.body.as_ref()?.json.as_ref()?.get(name)?;
                Some(JsonType::of(
                    endpoint.json_types.get(name).copied(),
                    param.kind,
                ))
            });
            let text = match (kind, value) {
                (Some(JsonType::Object), Value::Object(_))
                | (Some(JsonType::Array), Value::Array(_)) => value.to_string(),
                (Some(kind @ (JsonType::Object | JsonType::Array)), _) => {
                    return Err(CallError::Refused(format!(
                        "{name} must have JSON type {}.",
                        kind.schema_type()
                    )));
                }
                (_, Value::String(text)) => text.clone(),
                (_, Value::Number(number)) => number.to_string(),
                (_, Value::Bool(flag)) => flag.to_string(),
                _ => return Err(CallError::NotScalar(name.clone())),
            };
            Ok((name.clone(), text))
        })
        .collect()
}

impl Credentials {
    /// Reads the sign-in the bundle's `auth` names. `dir` is the bundle's folder,
    /// where `auth.file` lives. `env` is the environment, which a test can hand in.
    pub fn load(
        auth: &Auth,
        dir: &Path,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, LoadError> {
        Ok(match auth.mode {
            AuthMode::None => Self::None,
            AuthMode::Env => env_sign_in(auth, env),
            AuthMode::File => Self::Headers(read_sign_in_file(
                &dir.join(auth.file.as_deref().unwrap_or_default()),
            )?),
        })
    }
}

/// Every variable of `auth.env` and its value, or the names of the ones not set.
/// Nothing is sent with half a sign-in: the names of all that are missing come back.
fn env_sign_in(auth: &Auth, env: impl Fn(&str) -> Option<String>) -> Credentials {
    let mut found = Record::new();
    let mut missing = Vec::new();
    for (header, variable) in auth.env.iter().flatten() {
        // An empty variable holds no sign-in.
        match env(variable).filter(|value| !value.is_empty()) {
            Some(value) => {
                found.insert(header.clone(), value);
            }
            None => missing.push(variable.clone()),
        }
    }
    if missing.is_empty() {
        Credentials::Headers(found)
    } else {
        Credentials::Missing(missing)
    }
}

/// The file of `auth.mode` `file`: what one export saw of the sign-in.
#[derive(Deserialize)]
struct SignInFile {
    #[serde(default)]
    headers: Record<String>,
}

fn read_sign_in_file(path: &Path) -> Result<Record<String>, LoadError> {
    let failed = |message: String| LoadError {
        path: path.to_owned(),
        message,
    };
    let text = std::fs::read_to_string(path)
        .map_err(|error| failed(format!("cannot read it: {error}")))?;
    if !owner_only(path) {
        return Err(failed(
            "other users can read it. Run chmod 600 on it".to_owned(),
        ));
    }
    let file: SignInFile = serde_json::from_str(&text)
        .map_err(|error| failed(format!("not a sign-in file: {error}")))?;
    if file.headers.is_empty() {
        return Err(failed("it holds no headers".to_owned()));
    }
    Ok(file.headers)
}

/// Whether only the owner can read the file. Other systems have no such mode bits.
#[cfg(unix)]
fn owner_only(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).is_ok_and(|meta| meta.permissions().mode() & 0o077 == 0)
}

#[cfg(not(unix))]
fn owner_only(_path: &Path) -> bool {
    true
}

/// Whether both addresses have one origin.
fn same_origin(a: &str, b: &str) -> bool {
    let origin = |text: &str| Url::parse(text).ok().map(|url| url.origin());
    match (origin(a), origin(b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Whether the header is one call of a command carried, which the compiler keeps
/// per command, and not a credential of the site.
fn session_header(name: &str) -> bool {
    name.contains("csrf") || name.contains("xsrf")
}

/// The JSON body of the command with every flag that has a value, each at the type
/// it goes out as. `None` when the command has no JSON field or no flag was given.
fn json_body(endpoint: &ApiEndpoint, flags: &Record<String>) -> Result<Option<String>, CallError> {
    let Some(fields) = endpoint
        .command
        .body
        .as_ref()
        .and_then(|body| body.json.as_ref())
        .filter(|fields| !fields.is_empty())
    else {
        return Ok(None);
    };
    let mut object = Map::new();
    for (name, param) in fields {
        match flags.get(name).filter(|value| !value.is_empty()) {
            Some(text) => {
                let kind = JsonType::of(endpoint.json_types.get(name).copied(), param.kind);
                object.insert(name.clone(), json_value(kind, name, text)?);
            }
            None if param.required => return Err(CallError::Missing(name.clone())),
            None => {}
        }
    }
    Ok((!object.is_empty()).then(|| Value::Object(object).to_string()))
}

/// The value of a JSON field at the type the bundle says it goes out as. A text
/// that is not of that type is refused: sending it as something else is the 400
/// this crate exists to avoid.
fn json_value(kind: JsonType, name: &str, text: &str) -> Result<Value, CallError> {
    match kind {
        JsonType::String => Ok(Value::String(text.to_owned())),
        JsonType::Array | JsonType::Object => serde_json::from_str(text)
            .ok()
            .filter(if kind == JsonType::Object {
                Value::is_object
            } else {
                Value::is_array
            })
            .ok_or_else(|| {
                CallError::Refused(format!(
                    "{name} must have JSON type {}.",
                    kind.schema_type()
                ))
            }),
        JsonType::Number => serde_json::from_str(text)
            .ok()
            .filter(Value::is_number)
            .ok_or(CallError::NotANumber(name.to_owned())),
        JsonType::Bool => match text {
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            _ => Err(CallError::NotABool(name.to_owned())),
        },
    }
}

/// The text a call answers with, or why nothing is answered.
fn present(reply: Reply, effect: CliEffect, auth: &Auth) -> Result<String, CallError> {
    if let Some(error) = reply.error.as_deref().filter(|error| !error.is_empty()) {
        return Err(match effect {
            CliEffect::Read => CallError::SendFailed(scrub_secrets(error)),
            // A write may have arrived, and its error could hold a secret.
            _ => CallError::OutcomeUnknown,
        });
    }
    let body = scrub_secrets(&reply.body);
    let kept = cut(&body, BODY_MAX);
    let mut text = format!("HTTP {}\n{kept}", reply.status);
    if kept.len() < body.len() {
        text.push_str("\n[The body was cut at 64 KiB.]");
    }
    if matches!(reply.status, 401 | 403) {
        text.push('\n');
        text.push_str(&sign_in_hint(auth));
    }
    Ok(text)
}

/// The first `max` bytes of `text`, up to a character boundary.
fn cut(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// What to do about a 401 or a 403. A sign-in is a snapshot of the session the
/// export saw, so it goes stale.
fn sign_in_hint(auth: &Auth) -> String {
    match auth.mode {
        AuthMode::None => {
            "The bundle was exported without a sign-in. Export it again and include your sign-in."
                .to_owned()
        }
        AuthMode::Env => {
            let variables: Vec<&str> = auth
                .env
                .iter()
                .flatten()
                .map(|(_, variable)| variable.as_str())
                .collect();
            format!(
                "The sign-in is missing or has expired. Set {} again or export the bundle again with your sign-in included.",
                variables.join(" and ")
            )
        }
        AuthMode::File => format!(
            "The sign-in in {} is missing or has expired. Export the bundle again with your sign-in included.",
            auth.file.as_deref().unwrap_or("the sign-in file")
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rever_cli_spec::cli_spec::{CliBody, CliParam, CliParamKind};
    use rstest::rstest;
    use serde_json::json;

    use super::*;
    use crate::test_support::{bundle as fixture, flags as values, ok, runner};

    fn failed(error: &str) -> Reply {
        Reply {
            error: Some(error.to_owned()),
            ..Reply::default()
        }
    }

    fn file_auth(file: &str) -> Auth {
        Auth {
            mode: AuthMode::File,
            env: None,
            file: Some(file.to_owned()),
        }
    }

    fn failure(error: CallError) -> String {
        error.to_string()
    }

    /// A folder for one test. It goes when the test ends.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "rever-api-export-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).expect("makes the folder");
            Self(dir)
        }

        #[cfg(unix)]
        fn file(&self, name: &str, text: &str, mode: u32) -> PathBuf {
            use std::os::unix::fs::PermissionsExt as _;
            let path = self.0.join(name);
            std::fs::write(&path, text).expect("writes the file");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("sets the mode");
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    mod plan {
        use super::*;

        #[test]
        fn a_read_is_planned_with_its_path_and_query_flags() {
            let (runner, _) = runner(&fixture(), Credentials::None, ok(""));
            let request = runner
                .plan(
                    &runner.bundle().endpoints[0],
                    &values(&[("id0", "7"), ("sig", "a b")]),
                )
                .expect("plans");
            assert_eq!(
                (
                    request.url.as_str(),
                    request.method.as_str(),
                    request.body.as_deref()
                ),
                ("https://api.shop.test/api/product/7?sig=a+b", "GET", None)
            );
        }

        #[test]
        fn a_path_value_is_percent_encoded() {
            let (runner, _) = runner(&fixture(), Credentials::None, ok(""));
            let request = runner
                .plan(
                    &runner.bundle().endpoints[0],
                    &values(&[("id0", "a/b?c d")]),
                )
                .expect("plans");
            assert_eq!(
                request.url,
                "https://api.shop.test/api/product/a%2Fb%3Fc%20d"
            );
        }

        #[test]
        fn headers_carry_the_common_headers_and_the_sign_in() {
            let credentials = Credentials::Headers(
                [
                    ("cookie".to_owned(), "sid=abc".to_owned()),
                    ("authorization".to_owned(), "Bearer abc".to_owned()),
                ]
                .into_iter()
                .collect(),
            );
            let (runner, _) = runner(&fixture(), credentials, ok(""));
            let request = runner
                .plan(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .expect("plans");
            assert_eq!(
                request.headers,
                [
                    ("user-agent".to_owned(), "Mozilla/5.0".to_owned()),
                    ("origin".to_owned(), "https://shop.test".to_owned()),
                    ("cookie".to_owned(), "sid=abc".to_owned()),
                    ("authorization".to_owned(), "Bearer abc".to_owned()),
                ]
            );
        }

        #[test]
        fn a_json_body_carries_the_json_content_type() {
            let mut bundle = fixture();
            bundle.writes = true;
            let (runner, _) = runner(&bundle, Credentials::None, ok(""));
            let request = runner
                .plan(&runner.bundle().endpoints[1], &values(&[("title", "Hat")]))
                .expect("plans");
            assert_eq!(
                (
                    request.body.as_deref(),
                    request
                        .headers
                        .iter()
                        .find(|(name, _)| name == "content-type"),
                ),
                (
                    Some(r#"{"title":"Hat"}"#),
                    Some(&("content-type".to_owned(), "application/json".to_owned()))
                )
            );
        }

        #[test]
        fn a_form_body_carries_the_form_content_type() {
            let mut bundle = fixture();
            bundle.writes = true;
            bundle.endpoints[1].json_types.clear();
            bundle.endpoints[1].command.body = Some(CliBody {
                json: None,
                form: Some(
                    [
                        (
                            "a".to_owned(),
                            CliParam {
                                kind: CliParamKind::String,
                                required: false,
                            },
                        ),
                        (
                            "ok".to_owned(),
                            CliParam {
                                kind: CliParamKind::Bool,
                                required: false,
                            },
                        ),
                    ]
                    .into_iter()
                    .collect(),
                ),
            });
            let (runner, _) = runner(&bundle, Credentials::None, ok(""));
            let request = runner
                .plan(
                    &runner.bundle().endpoints[1],
                    &values(&[("a", "1"), ("ok", "true")]),
                )
                .expect("plans");
            assert_eq!(
                (
                    request.body.as_deref(),
                    request
                        .headers
                        .iter()
                        .find(|(name, _)| name == "content-type"),
                ),
                (
                    Some("a=1&ok=true"),
                    Some(&(
                        "content-type".to_owned(),
                        "application/x-www-form-urlencoded".to_owned()
                    ))
                )
            );
        }

        #[test]
        fn a_session_header_goes_only_to_the_command_that_lists_it() {
            let credentials = Credentials::Headers(
                [
                    ("cookie".to_owned(), "sid=abc".to_owned()),
                    ("x-csrf-token".to_owned(), "tok".to_owned()),
                ]
                .into_iter()
                .collect(),
            );
            let mut bundle = fixture();
            bundle.writes = true;
            let (runner, _) = runner(&bundle, credentials, ok(""));
            let names = |index: usize| -> Vec<String> {
                let given = if index == 0 {
                    values(&[("id0", "7")])
                } else {
                    values(&[("title", "Hat")])
                };
                runner
                    .plan(&runner.bundle().endpoints[index], &given)
                    .expect("plans")
                    .headers
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect()
            };
            assert_eq!(names(0), ["user-agent", "origin", "cookie"]);
            assert_eq!(
                names(1),
                [
                    "user-agent",
                    "origin",
                    "content-type",
                    "cookie",
                    "x-csrf-token"
                ]
            );
        }

        #[test]
        fn a_write_is_refused_until_the_bundle_enables_writes() {
            let (runner, _) = runner(&fixture(), Credentials::None, ok(""));
            let error = runner
                .plan(&runner.bundle().endpoints[1], &values(&[]))
                .expect_err("refused");
            assert_eq!(
                failure(error),
                "writes disabled for this CLI. Set \"writes\": true in the bundle to allow it."
            );
        }

        #[test]
        fn an_endpoint_of_unknown_effect_is_refused_like_a_write() {
            let mut bundle = fixture();
            bundle.endpoints[1].command.effect = CliEffect::Unknown;
            let (runner, _) = runner(&bundle, Credentials::None, ok(""));
            assert!(matches!(
                runner.plan(&runner.bundle().endpoints[1], &values(&[])),
                Err(CallError::WritesDisabled)
            ));
        }

        #[rstest]
        #[case::left_out(vec![])]
        #[case::empty(vec![("id0", "")])]
        fn a_path_flag_without_a_value_is_named(#[case] given: Vec<(&str, &str)>) {
            let (runner, _) = runner(&fixture(), Credentials::None, ok(""));
            let error = runner
                .plan(&runner.bundle().endpoints[0], &values(&given))
                .expect_err("refused");
            assert_eq!(failure(error), "missing id0");
        }

        #[test]
        fn json_fields_go_out_at_their_captured_type() {
            let mut bundle = fixture();
            bundle.writes = true;
            let (runner, _) = runner(&bundle, Credentials::None, ok(""));
            let request = runner
                .plan(
                    &runner.bundle().endpoints[1],
                    &values(&[("zip", "01234"), ("count", "7"), ("done", "true")]),
                )
                .expect("plans");
            assert_eq!(
                request.body.as_deref(),
                Some(r#"{"zip":"01234","count":7,"done":true}"#)
            );
        }

        #[test]
        fn without_a_captured_type_a_field_takes_the_type_its_kind_says() {
            let mut bundle = fixture();
            bundle.writes = true;
            bundle.endpoints[1].json_types.clear();
            let (runner, _) = runner(&bundle, Credentials::None, ok(""));
            // The compiler read "12345" as an int off its text, so out it goes as one.
            let request = runner
                .plan(
                    &runner.bundle().endpoints[1],
                    &values(&[("zip", "12345"), ("title", "Hat")]),
                )
                .expect("plans");
            assert_eq!(
                request.body.as_deref(),
                Some(r#"{"zip":12345,"title":"Hat"}"#)
            );
        }

        #[test]
        fn a_number_field_takes_a_decimal() {
            let mut bundle = fixture();
            bundle.writes = true;
            let (runner, _) = runner(&bundle, Credentials::None, ok(""));
            let request = runner
                .plan(&runner.bundle().endpoints[1], &values(&[("count", "1.5")]))
                .expect("plans");
            assert_eq!(request.body.as_deref(), Some(r#"{"count":1.5}"#));
        }

        #[test]
        fn a_json_flag_left_out_sends_no_field() {
            let mut bundle = fixture();
            bundle.writes = true;
            let (runner, _) = runner(&bundle, Credentials::None, ok(""));
            let request = runner
                .plan(&runner.bundle().endpoints[1], &values(&[("count", "1")]))
                .expect("plans");
            assert_eq!(request.body.as_deref(), Some(r#"{"count":1}"#));
        }

        #[test]
        fn a_required_json_flag_without_a_value_is_named() {
            let mut bundle = fixture();
            bundle.writes = true;
            let fields = bundle.endpoints[1]
                .command
                .body
                .as_mut()
                .and_then(|body| body.json.as_mut())
                .expect("json fields");
            fields.get_mut("title").expect("title").required = true;
            let (runner, _) = runner(&bundle, Credentials::None, ok(""));
            let error = runner
                .plan(&runner.bundle().endpoints[1], &values(&[("count", "1")]))
                .expect_err("refused");
            assert_eq!(failure(error), "missing title");
        }

        #[rstest]
        #[case::number("count", "abc", "count must be a number.")]
        #[case::bool("done", "yes", "done must be true or false.")]
        fn a_value_outside_its_type_is_refused(
            #[case] name: &str,
            #[case] value: &str,
            #[case] expected: &str,
        ) {
            let mut bundle = fixture();
            bundle.writes = true;
            let (runner, _) = runner(&bundle, Credentials::None, ok(""));
            let error = runner
                .plan(&runner.bundle().endpoints[1], &values(&[(name, value)]))
                .expect_err("refused");
            assert_eq!(failure(error), expected);
        }

        #[test]
        fn an_unknown_flag_is_refused_with_the_flags_the_command_takes() {
            let (runner, _) = runner(&fixture(), Credentials::None, ok(""));
            let error = runner
                .plan(
                    &runner.bundle().endpoints[0],
                    &values(&[("id0", "7"), ("nope", "1")]),
                )
                .expect_err("refused");
            assert_eq!(
                failure(error),
                "unknown flag \"nope\". This command takes id0 sig."
            );
        }

        #[test]
        fn a_request_may_not_leave_the_origin_of_the_bundle() {
            let mut bundle = fixture();
            bundle.endpoints[0].command.path = "//evil.example/api".to_owned();
            let (runner, _) = runner(&bundle, Credentials::None, ok(""));
            let error = runner
                .plan(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .expect_err("refused");
            assert_eq!(
                failure(error),
                "the request to https://evil.example/api leaves the origin of the bundle"
            );
        }

        #[test]
        fn a_command_the_bundle_does_not_have_is_named_with_the_ones_it_has() {
            let (runner, _) = runner(&fixture(), Credentials::None, ok(""));
            let error = runner.command("nope").expect_err("refused");
            assert_eq!(
                failure(error),
                "unknown command \"nope\". The bundle has get-api-product-id0 post-api-items."
            );
        }

        #[test]
        fn nested_json_arguments_follow_the_declared_body_types() {
            let mut bundle = fixture();
            let endpoint = &mut bundle.endpoints[1];
            let body = endpoint.command.body.as_mut().expect("body");
            let fields = body.json.as_mut().expect("JSON");
            fields.get_mut("title").expect("title").kind = CliParamKind::Object;
            endpoint.json_types.insert("done".into(), JsonType::Array);
            let input = json!({"title":{"a":[1,true]},"done":[{"b":3}]});
            let flags =
                flags_for(input.as_object().expect("object"), Some(endpoint)).expect("flags");
            let body = json_body(endpoint, &flags)
                .expect("valid body")
                .expect("body");
            assert_eq!(serde_json::from_str::<Value>(&body).expect("JSON"), input);
            assert!(json_body(endpoint, &values(&[("title", "[]")])).is_err());
            assert!(json_body(endpoint, &values(&[("done", "invalid")])).is_err());
            for wrong in [json!({"title":[]}), json!({"done":{}}), json!({"id0":[]})] {
                assert!(flags_for(wrong.as_object().expect("object"), Some(endpoint)).is_err());
            }
        }

        #[test]
        fn flags_are_read_from_scalar_arguments() {
            let arguments = json!({ "id0": "7", "count": 3, "done": true });
            assert_eq!(
                flags(arguments.as_object().expect("an object")).expect("flags"),
                values(&[("id0", "7"), ("count", "3"), ("done", "true")])
            );
        }

        #[rstest]
        #[case::object(json!({ "a": 1 }))]
        #[case::array(json!([1]))]
        #[case::null(json!(null))]
        fn an_argument_that_is_not_a_scalar_is_refused(#[case] value: Value) {
            let arguments = Map::from_iter([("a".to_owned(), value)]);
            assert_eq!(
                flags(&arguments).expect_err("refused").to_string(),
                "a is not a string or a number or true or false."
            );
        }
    }

    mod call {
        use super::*;

        #[tokio::test]
        async fn a_read_answers_its_status_and_body() {
            let (runner, fake) = runner(&fixture(), Credentials::None, ok(r#"{"id":7}"#));
            let answer = runner
                .call(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect("answers");
            assert_eq!(answer, "HTTP 200\n{\"id\":7}");
            assert_eq!(fake.sent().len(), 1);
        }

        #[tokio::test]
        async fn a_refused_call_sends_nothing() {
            let (runner, fake) = runner(&fixture(), Credentials::None, ok(""));
            let _ = runner
                .call(&runner.bundle().endpoints[1], &values(&[]))
                .await;
            assert!(fake.sent().is_empty());
        }

        #[tokio::test]
        async fn a_body_is_masked_and_cut_at_64_kib() {
            let reply = Reply {
                body: format!("Bearer abcdefghijklmnop{}", "é".repeat(50_000)),
                ..ok("")
            };
            let (runner, _) = runner(&fixture(), Credentials::None, reply);
            let answer = runner
                .call(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect("answers");
            let (status, rest) = answer.split_once('\n').expect("a status line");
            let (body, note) = rest.split_once('\n').expect("a note");
            assert_eq!(
                (
                    status,
                    note,
                    body.starts_with("Bearer ****"),
                    body.len() >= BODY_MAX - 1
                ),
                ("HTTP 200", "[The body was cut at 64 KiB.]", true, true)
            );
        }

        #[tokio::test]
        async fn a_write_that_gets_no_answer_reports_an_unknown_outcome_and_nothing_else() {
            let mut bundle = fixture();
            bundle.writes = true;
            let (runner, _) = runner(
                &bundle,
                Credentials::None,
                failed(
                    "error sending request for url (https://api.shop.test/api/items?token=SECRET)",
                ),
            );
            let error = runner
                .call(&runner.bundle().endpoints[1], &values(&[("title", "Hat")]))
                .await
                .expect_err("no answer");
            assert_eq!(
                failure(error),
                "action_outcome_unknown. The request was sent and no answer came back. Check whether it arrived before you send it again."
            );
        }

        #[tokio::test]
        async fn a_read_that_gets_no_answer_reports_the_error_without_secrets() {
            let (runner, _) = runner(
                &fixture(),
                Credentials::None,
                failed(
                    "error sending request for url (https://api.shop.test/x): Bearer abcdefghijklmnop",
                ),
            );
            let error = runner
                .call(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect_err("no answer");
            assert_eq!(
                failure(error),
                "error sending request for url (https://api.shop.test/x): Bearer ****"
            );
        }

        #[rstest]
        #[case::unauthorized(401)]
        #[case::forbidden(403)]
        #[tokio::test]
        async fn a_401_or_403_adds_the_sign_in_hint_of_an_env_bundle(#[case] status: u16) {
            let (runner, _) = runner(
                &fixture(),
                Credentials::Headers(Record::new()),
                Reply { status, ..ok("") },
            );
            let answer = runner
                .call(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect("answers");
            assert_eq!(
                answer,
                format!(
                    "HTTP {status}\n\nThe sign-in is missing or has expired. Set REVER_API_COOKIE and REVER_API_AUTHORIZATION again or export the bundle again with your sign-in included."
                )
            );
        }

        #[tokio::test]
        async fn a_401_of_a_bundle_without_sign_in_says_the_bundle_has_none() {
            let mut bundle = fixture();
            bundle.auth = Auth::default();
            let (runner, _) = runner(
                &bundle,
                Credentials::None,
                Reply {
                    status: 401,
                    ..ok("")
                },
            );
            let answer = runner
                .call(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect("answers");
            assert_eq!(
                answer,
                "HTTP 401\n\nThe bundle was exported without a sign-in. Export it again and include your sign-in."
            );
        }

        #[tokio::test]
        async fn a_401_of_a_file_bundle_names_the_file() {
            let mut bundle = fixture();
            bundle.auth = file_auth("secrets.json");
            let (runner, _) = runner(
                &bundle,
                Credentials::None,
                Reply {
                    status: 403,
                    ..ok("")
                },
            );
            let answer = runner
                .call(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect("answers");
            assert_eq!(
                answer,
                "HTTP 403\n\nThe sign-in in secrets.json is missing or has expired. Export the bundle again with your sign-in included."
            );
        }

        #[tokio::test]
        async fn an_env_sign_in_that_is_not_set_names_the_variable_and_sends_nothing() {
            let credentials = Credentials::load(&fixture().auth, Path::new("."), |variable| {
                (variable == "REVER_API_COOKIE").then(|| "sid=abc".to_owned())
            })
            .expect("reads");
            assert_eq!(
                credentials,
                Credentials::Missing(["REVER_API_AUTHORIZATION".to_owned()].into())
            );
            let (runner, fake) = runner(&fixture(), credentials, ok(""));
            let error = runner
                .call(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect_err("no sign-in");
            assert_eq!(
                failure(error),
                "No sign-in for api.shop.test. Set REVER_API_AUTHORIZATION in the environment or export the bundle again with your sign-in included."
            );
            assert!(fake.sent().is_empty());
        }

        #[tokio::test]
        async fn an_env_sign_in_is_read_once_at_start() {
            let credentials = Credentials::load(&fixture().auth, Path::new("."), |variable| {
                Some(format!("value of {variable}"))
            })
            .expect("reads");
            assert_eq!(
                credentials,
                Credentials::Headers(
                    [
                        ("cookie".to_owned(), "value of REVER_API_COOKIE".to_owned()),
                        (
                            "authorization".to_owned(),
                            "value of REVER_API_AUTHORIZATION".to_owned()
                        ),
                    ]
                    .into_iter()
                    .collect()
                )
            );
        }

        #[cfg(unix)]
        #[test]
        fn a_sign_in_file_is_read_from_the_bundle_folder() {
            let scratch = Scratch::new();
            scratch.file(
                "secrets.json",
                r#"{ "origin": "https://api.shop.test", "capturedAt": "2026-12-09T09:42:30Z",
                     "headers": { "cookie": "session=abc", "authorization": "Bearer abc" } }"#,
                0o600,
            );
            let credentials =
                Credentials::load(&file_auth("secrets.json"), &scratch.0, |_| None).expect("reads");
            assert_eq!(
                credentials,
                Credentials::Headers(
                    [
                        ("cookie".to_owned(), "session=abc".to_owned()),
                        ("authorization".to_owned(), "Bearer abc".to_owned()),
                    ]
                    .into_iter()
                    .collect()
                )
            );
        }

        #[cfg(unix)]
        #[test]
        fn a_sign_in_file_that_others_can_read_is_refused() {
            let scratch = Scratch::new();
            let path = scratch.file("secrets.json", r#"{"headers":{"cookie":"a"}}"#, 0o644);
            let error = Credentials::load(&file_auth("secrets.json"), &scratch.0, |_| None)
                .expect_err("refused");
            assert_eq!(
                error.to_string(),
                format!(
                    "{}: other users can read it. Run chmod 600 on it",
                    path.display()
                )
            );
        }

        #[cfg(unix)]
        #[test]
        fn a_sign_in_file_that_is_not_json_is_refused() {
            let scratch = Scratch::new();
            let path = scratch.file("secrets.json", "cookie=a", 0o600);
            let error = Credentials::load(&file_auth("secrets.json"), &scratch.0, |_| None)
                .expect_err("refused");
            assert!(
                error
                    .to_string()
                    .starts_with(&format!("{}: not a sign-in file: ", path.display()))
            );
        }

        #[test]
        fn a_sign_in_file_that_is_not_there_says_so() {
            let scratch = Scratch::new();
            let error = Credentials::load(&file_auth("secrets.json"), &scratch.0, |_| None)
                .expect_err("refused");
            assert_eq!(
                (
                    error.path.clone(),
                    error.to_string().starts_with(&format!(
                        "{}: cannot read it: ",
                        scratch.0.join("secrets.json").display()
                    ))
                ),
                (scratch.0.join("secrets.json"), true)
            );
        }
    }
}
