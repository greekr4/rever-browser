//! The call core: a bundle, an endpoint and flag values become one request, and
//! what comes back becomes an [`Answer`] without secrets. Nothing here opens a
//! connection: the request goes through a [`Transport`].

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use rever_cli_spec::cli_spec::{
    BodyKind, CliCommand, CliEffect, OUTCOME_UNKNOWN, Record, body_kind, build_cli_request,
    command_flag_names, run_effect, run_gate, scrub_secrets,
};
use rever_core::secret_scan::mask_url_secrets;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

use crate::bundle::{
    ApiBundle, ApiEndpoint, Auth, AuthMode, JsonType, LoadError, SentWith, USER_AGENT,
    is_sign_in_path, walks,
};
use crate::check::Rule;
use crate::openapi::json_types;

/// How long one request may take, as long as the Client shelf waits for the same call.
pub const TIMEOUT: Duration = Duration::from_secs(30);

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// One request to the site, ready for the transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    /// Whether it is the call that signs in: its own answer has the cookies of the login.
    pub signs_in: bool,
    /// For a request of a check: where a redirect of it may lead.
    pub(crate) rule: Option<Rule>,
}

/// What the transport answered. `status` is 0 when nothing arrived, and `error`
/// then says why.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub body: String,
    pub error: Option<String>,
    /// What the site set: every `Set-Cookie` header of the answer.
    pub set_cookies: Vec<String>,
    /// The body goes on after what `body` has of it.
    pub cut: bool,
    /// The body is not UTF-8 text, so some of its bytes were replaced.
    pub lossy: bool,
    /// The address a redirect of the site leads to, whether it was followed or not.
    pub led_to: Option<String>,
    /// There was no connection to the site, so the request never went out.
    pub unsent: bool,
}

/// What the site answered to one call, with every secret masked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub body: String,
    /// The body goes on after what `body` has of it.
    pub cut: bool,
    /// The body is not UTF-8 text, so some of its bytes were replaced.
    pub lossy: bool,
    /// See [`Reply::led_to`]. The secrets in it are masked.
    pub led_to: Option<String>,
    /// What there is to say beside the body, a line each: a variable that is not set, or
    /// what to do about a 401.
    pub notes: Vec<String>,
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
    /// Why the call is a write, from the gate.
    #[error("{0}. Set \"writes\": true in the bundle to allow it.")]
    WritesDisabled(String),
    #[error("missing {0}")]
    Missing(String),
    /// The flag, then the flags the command takes.
    #[error("unknown flag {0:?}. This command takes {1}.")]
    UnknownFlag(String, String),
    #[error("{0} must be a number.")]
    NotANumber(String),
    #[error("{0} must be true or false.")]
    NotABool(String),
    /// The URL the request would go to.
    #[error("the request to {0} leaves the origin of the bundle")]
    OutsideOrigin(String),
    /// The request builder refused the command, with its own message.
    #[error("{0}")]
    Refused(String),
    /// There was no connection to the site, and why. A write can be sent again too.
    #[error("the request never reached {0}: {1}")]
    NotSent(String, String),
    /// The request was not answered. A read can be sent again.
    #[error("{0}")]
    SendFailed(String),
    #[error(
        "{}. The request was sent and no answer came back. Check whether it arrived before you send it again.",
        OUTCOME_UNKNOWN
    )]
    OutcomeUnknown,
}

impl CallError {
    /// Whether the request went out. Every other error is about the call itself.
    pub fn was_sent(&self) -> bool {
        matches!(self, Self::SendFailed(_) | Self::OutcomeUnknown)
    }
}

/// The sign-in the requests carry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Credentials {
    /// `auth.mode` is `none`.
    #[default]
    None,
    /// A credential header and its value.
    Headers(Record<String>),
    /// `auth.mode` is `env` and a variable is not set: the credential headers of the
    /// ones that are, and each other header with its variable, for the caller to read.
    Partly {
        set: Record<String>,
        missing: Record<String>,
    },
}

/// Runs the endpoints of one bundle.
pub struct Runner {
    bundle: ApiBundle,
    credentials: Credentials,
    transport: Arc<dyn Transport>,
    kept: Option<Arc<KeptSignIn>>,
    /// Whether it sends nothing that may write ([`Runner::only_reads`]).
    only_reads: bool,
    /// The one command that the user named for a check.
    named: Option<String>,
}

/// What a runner keeps of the site's answers: the token after the call that signs
/// in answered, and every cookie the site set. In memory, and in a file beside the
/// bundle so that the next run of the command line has it too. The token is never
/// printed.
#[derive(Default)]
pub struct KeptSignIn {
    kept: Mutex<Kept>,
    file: Option<PathBuf>,
    /// The origin the kept sign-in is for, written into the file with it.
    origin: Option<String>,
}

/// What a runner keeps of a site's answers.
#[derive(Clone, Default, Serialize)]
struct Kept {
    /// What the token of the sign-in call fills, when it answered.
    headers: Option<Record<String>>,
    /// Every cookie the site set, in the order it set them. A client has no
    /// cookie jar, so the runner is one.
    cookies: Vec<Cookie>,
}

/// A cookie the site set, with what limits where it goes and how long.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Cookie {
    name: String,
    value: String,
    /// The path it goes to, and every path below it.
    path: String,
    /// Sent over HTTPS only. A loopback host counts as secure, as browsers do.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    secure: bool,
    /// When it ends, in seconds since 1970. `None` keeps it until the site
    /// takes it back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires: Option<u64>,
}

impl Cookie {
    /// Whether the cookie goes with a request to `url` at `now` (seconds since 1970).
    fn goes_to(&self, url: &Url, now: u64) -> bool {
        let secure = url.scheme() == "https"
            || match url.host() {
                Some(url::Host::Domain(host)) => host == "localhost",
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
        !self.ended(now) && (!self.secure || secure) && path_matches(&self.path, url.path())
    }

    fn ended(&self, now: u64) -> bool {
        self.expires.is_some_and(|expires| expires <= now)
    }
}

/// Whether a cookie of `path` goes to a request for `request` (RFC 6265 5.1.4):
/// the same path, or one below it.
fn path_matches(path: &str, request: &str) -> bool {
    request == path
        || request.starts_with(path)
            && (path.ends_with('/') || request[path.len()..].starts_with('/'))
}

/// Now, in seconds since 1970.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The cookies of `cookies` that go with a request to `url` at `now`, the longest
/// path first, as a browser orders them.
fn cookies_for<'a>(cookies: &'a [Cookie], url: &str, now: u64) -> Vec<&'a Cookie> {
    let Ok(url) = Url::parse(url) else {
        return Vec::new();
    };
    let mut going: Vec<&Cookie> = cookies
        .iter()
        .filter(|cookie| cookie.goes_to(&url, now))
        .collect();
    going.sort_by_key(|cookie| std::cmp::Reverse(cookie.path.len()));
    going
}

impl KeptSignIn {
    /// A keeper that also writes the sign-in into `file`. `None` keeps it in memory only.
    pub fn in_file(file: Option<PathBuf>) -> Self {
        Self {
            kept: Mutex::new(Kept::default()),
            file,
            origin: None,
        }
    }

    /// A keeper for the site at `origin` that holds what an earlier run wrote into
    /// `file`. A file that is not there, that others can read, that does not read or
    /// that was kept for another origin keeps nothing.
    pub fn read(file: PathBuf, origin: &str) -> Self {
        let kept = read_sign_in_file(&file)
            .ok()
            .filter(|kept| {
                kept.origin
                    .as_deref()
                    .is_some_and(|made| same_origin(made, origin))
            })
            .map(|file| Kept {
                headers: (!file.headers.is_empty()).then_some(file.headers),
                cookies: file.cookies,
            })
            .unwrap_or_default();
        Self {
            kept: Mutex::new(kept),
            file: Some(file),
            origin: Some(origin.to_owned()),
        }
    }

    /// What is kept.
    fn kept(&self) -> Kept {
        self.kept.lock().expect("not poisoned").clone()
    }

    /// Keeps the token of the sign-in call.
    fn keep(&self, headers: Record<String>) {
        self.change(|kept| kept.headers = Some(headers));
    }

    /// Keeps what the site set in `reply` to a request for `url`: a cookie it set,
    /// or one it took back. A cookie that has ended is dropped.
    // shortcut: the cookies of a followed same-origin redirect's 3xx are lost and a cookie without Path takes the first URL's default path, since reqwest's redirect policy shows no headers. The sign-in call follows none that leads to a page; follow redirects by hand in send_verified_same_origin if another call has to keep such a cookie.
    fn keep_cookies(&self, reply: &Reply, url: &str) {
        let (Ok(url), false) = (Url::parse(url), reply.set_cookies.is_empty()) else {
            return;
        };
        let now = now();
        self.change(|kept| {
            for header in &reply.set_cookies {
                if let Some(cookie) = set_cookie(header, &url, now) {
                    kept.cookies
                        .retain(|old| (&old.name, &old.path) != (&cookie.name, &cookie.path));
                    kept.cookies.push(cookie);
                }
            }
            kept.cookies.retain(|cookie| !cookie.ended(now));
        });
    }

    /// Changes what is kept and writes it into the file, for the next run.
    fn change(&self, change: impl FnOnce(&mut Kept)) {
        let mut kept = self.kept.lock().expect("not poisoned");
        change(&mut kept);
        let Some(file) = &self.file else {
            return;
        };
        let text = format!(
            "{}\n",
            serde_json::to_string_pretty(&SignInFile {
                origin: self.origin.clone(),
                headers: kept.headers.clone().unwrap_or_default(),
                cookies: kept.cookies.clone(),
            })
            .expect("a value of strings always writes")
        );
        if let Err(error) = crate::folder::write_private(file, &text) {
            eprintln!(
                "rever: the sign-in was not kept in {}: {error}",
                file.display()
            );
        }
    }
}

/// The cookie a `Set-Cookie` header of an answer to `url` sets at `now`, with its
/// `Path`, `Secure` and end (`Max-Age` before `Expires`). A cookie that ends at
/// once (`Max-Age=0`, an `Expires` in the past, or an `Expires` that does not read)
/// comes back ended, so keeping it drops the cookie of its name and path. An empty
/// value is a value (RFC 6265). `None` for a header that sets none.
fn set_cookie(header: &str, url: &Url, now: u64) -> Option<Cookie> {
    let mut parts = header.split(';');
    let (name, value) = parts.next()?.split_once('=')?;
    let mut cookie = Cookie {
        name: name.trim().to_owned(),
        value: value.trim().to_owned(),
        path: default_path(url.path()).to_owned(),
        secure: false,
        expires: None,
    };
    let mut max_age = None;
    for attribute in parts {
        let (key, text) = attribute.split_once('=').unwrap_or((attribute, ""));
        let text = text.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "path" if text.starts_with('/') => text.clone_into(&mut cookie.path),
            "secure" => cookie.secure = true,
            "max-age" => max_age = text.parse::<i64>().ok().or(max_age),
            // A date that does not read ends the cookie, so a cookie a server deletes
            // with a date of another form is never kept.
            "expires" => cookie.expires = Some(http_date(text).unwrap_or(0)),
            _ => {}
        }
    }
    if let Some(seconds) = max_age {
        // `Max-Age=0` or less ends it at once.
        cookie.expires = Some(
            u64::try_from(seconds)
                .ok()
                .filter(|seconds| *seconds > 0)
                .map_or(0, |seconds| now.saturating_add(seconds)),
        );
    }
    (!cookie.name.is_empty()).then_some(cookie)
}

/// The path a cookie set without a `Path` goes to (RFC 6265 5.1.4): the request
/// path up to its last `/`, or `/`.
fn default_path(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(last) => &path[..last],
    }
}

/// An HTTP date in seconds since 1970, also in the dashed form `Wed, 21-Oct-2026
/// 07:28:00 GMT` that many sites send. `None` for a date that does not read.
fn http_date(text: &str) -> Option<u64> {
    httpdate::parse_http_date(text)
        .or_else(|_| httpdate::parse_http_date(&text.replace('-', " ")))
        .ok()?
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs())
}

/// The value a csrf or xsrf session header repeats: the cookie named after what
/// is left of the header without its `x-` and its `-token`, as `x-csrf-token`
/// and the cookie `csrf`, `csrftoken` or `csrf-8202`. A `_` in the header reads as `-`.
/// Another header repeats none.
fn repeats(cookies: &[&Cookie], header: &str) -> Option<String> {
    let header = header.replace('_', "-");
    let stem = header.strip_prefix("x-").unwrap_or(&header);
    let stem = stem.strip_suffix("-token").unwrap_or(stem);
    if stem != "csrf" && stem != "xsrf" {
        return None;
    }
    let named = |test: &dyn Fn(&str) -> bool| {
        cookies
            .iter()
            .find(|cookie| test(&cookie.name))
            .map(|cookie| cookie.value.clone())
    };
    named(&|name| name == stem)
        .or_else(|| named(&|name| name == format!("{stem}token")))
        .or_else(|| named(&|name| name.starts_with(&format!("{stem}-"))))
}

impl Runner {
    /// A runner of `bundle` that takes its sign-in from `credentials` and sends through `transport`.
    pub fn new(bundle: ApiBundle, credentials: Credentials, transport: Arc<dyn Transport>) -> Self {
        Self {
            bundle,
            credentials,
            transport,
            kept: None,
            only_reads: false,
            named: None,
        }
    }

    /// A runner that keeps the token of its sign-in call in `kept`. `None` keeps none.
    #[must_use]
    pub fn keeping_sign_in(mut self, kept: Option<Arc<KeptSignIn>>) -> Self {
        self.kept = kept;
        self
    }

    /// A runner that sends no write, whatever the bundle says of one. For the command that
    /// the user `named` it takes the word of the export where there is only a doubt.
    #[must_use]
    pub(crate) fn only_reads(mut self, named: Option<&str>) -> Self {
        crate::check::only_reads(&mut self.bundle);
        self.only_reads = true;
        self.named = named.map(str::to_owned);
        self
    }

    /// The bundle used by this runner.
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
        if let Some(why) = endpoint.not_callable() {
            return Err(CallError::Refused(why.to_owned()));
        }
        // A POST to a login is the one write that runs while writes are off:
        // without it no call behind it could be made. A path value must not take it
        // to another path.
        let signs_in = self.bundle.runs_with_writes_off(command)
            && command
                .params
                .keys()
                .filter_map(|name| flags.get(name))
                .all(|value| !walks(value));
        let known = command_flag_names(command);
        if let Some(name) = flags.keys().find(|name| !known.contains(&name.as_str())) {
            return Err(CallError::UnknownFlag(name.clone(), known.join(" ")));
        }
        let gated = run_gate(command, flags, self.bundle.writes).map(CallError::WritesDisabled);
        if !signs_in && let Some(refusal) = gated {
            return Err(refusal);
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
        // The exception holds for the path the request goes to: the path of the URL
        // as it is sent, without its query and its fragment.
        if let Some(refusal) = gated
            && !Url::parse(&built.url).is_ok_and(|url| is_sign_in_path(url.path()))
        {
            return Err(refusal);
        }
        // The request builder types a JSON field off its text. The body is made
        // here instead, at the type the capture held.
        let sends = body_kind(command, flags).map_err(CallError::Refused)?;
        let json = match sends {
            Some(BodyKind::Json) => json_body(endpoint, flags)?,
            _ => None,
        };
        let mut headers: Vec<(String, String)> = self
            .bundle
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        // The fixed XHR mark and the header flags given.
        let given: Vec<String> = built.headers.keys().cloned().collect();
        headers.extend(built.headers);
        // A bundle exported before `api.json` named one still sends the curl script's.
        if !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
        {
            headers.insert(0, ("user-agent".to_owned(), USER_AGENT.to_owned()));
        }
        let body = json.or(built.body);
        if let Some(sends) = sends.filter(|_| body.is_some()) {
            headers.push((
                "content-type".to_owned(),
                command.content_type(sends).to_owned(),
            ));
        }
        // A header flag can be a sign-in header too (`x-auth-key`). The one given wins.
        let sign_in = self.sign_in(command, &built.url).into_iter();
        headers.extend(sign_in.filter(|(name, _)| !given.contains(name)));
        let mut request = Request {
            url: built.url,
            method: built.method,
            headers,
            body,
            signs_in: self.bundle.is_sign_in(command),
            rule: None,
        };
        if self.only_reads {
            let rule = Rule::new(command, self.named.as_deref());
            if let Some(why) = rule.refuses(&request, flags) {
                return Err(CallError::Refused(why));
            }
            request.rule = Some(rule);
        }
        Ok(request)
    }

    /// Plans, sends, and gives what the site answered. `Err` says why nothing is
    /// answered.
    pub async fn call(
        &self,
        endpoint: &ApiEndpoint,
        flags: &Record<String>,
    ) -> Result<Answer, CallError> {
        // A call `plan` refuses sends nothing, not even the CSRF call before it.
        let planned = self.plan(endpoint, flags)?;
        self.fetch_csrf(endpoint, &planned.url).await;
        let request = self.plan(endpoint, flags)?;
        let reply = self.transport.send(&request).await;
        self.kept
            .as_ref()
            .inspect(|kept| kept.keep_cookies(&reply, &request.url));
        self.keep_sign_in(endpoint, &reply);
        if let Some(error) = reply.error.as_deref().filter(|error| !error.is_empty()) {
            return Err(match run_effect(&endpoint.command, flags) {
                _ if reply.unsent => {
                    CallError::NotSent(self.bundle.base_url.clone(), scrub_secrets(error))
                }
                CliEffect::Read => CallError::SendFailed(scrub_secrets(error)),
                // A write may have arrived, and its error could hold a secret.
                _ => CallError::OutcomeUnknown,
            });
        }
        let mut notes = self.unset_variables(&request);
        let mut body = scrub_secrets(&reply.body);
        let mut led_to = reply
            .led_to
            .map(|address| mask_url_secrets(&address).into_owned());
        if self.bundle.is_sign_in(&endpoint.command) {
            // The site can hand out the session there too, under any name.
            led_to = led_to
                .and_then(|it| it.split([';', '?', '#']).next().map(str::to_owned))
                .filter(|path| !path.is_empty());
            body = masked_sign_in(&body).unwrap_or_else(|| {
                notes.push("The answer of the sign-in is not JSON and is not shown.".to_owned());
                String::new()
            });
        }
        if matches!(reply.status, 401 | 403) {
            notes.push(self.sign_in_hint());
        }
        Ok(Answer {
            status: reply.status,
            body,
            cut: reply.cut,
            lossy: reply.lossy,
            led_to,
            notes,
        })
    }

    /// Whether the sign-in of the bundle or of the environment goes with a call. It comes
    /// before the one the sign-in call keeps, so that call is no help when it has expired.
    fn brings_its_own(&self) -> bool {
        match &self.credentials {
            Credentials::Headers(_) => true,
            Credentials::Partly { set, .. } => !set.is_empty(),
            Credentials::None => false,
        }
    }

    /// What to do about a 401 or a 403. A sign-in is a snapshot of the session the
    /// export saw, so it goes stale.
    pub(crate) fn sign_in_hint(&self) -> String {
        // A bundle that knows its sign-in call, and sends no other sign-in, needs nothing else.
        if let Some(sign_in) = &self.bundle.sign_in
            && !self.brings_its_own()
        {
            return format!(
                "The sign-in is missing or has expired. Call `{}` once and the calls behind the sign-in carry it.",
                sign_in.command
            );
        }
        let auth = &self.bundle.auth;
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

    /// Keeps the token when `endpoint` is the call that signs in and the site took
    /// its answer. The token goes into the keeper alone: what is printed is masked.
    fn keep_sign_in(&self, endpoint: &ApiEndpoint, reply: &Reply) {
        let (Some(kept), Some(sign_in)) = (&self.kept, &self.bundle.sign_in) else {
            return;
        };
        if sign_in.command != endpoint.command.name
            || reply.error.is_some()
            || !(200..300).contains(&reply.status)
        {
            return;
        }
        if let Some(token) = token_of(&reply.body, sign_in.token.as_deref()) {
            kept.keep(
                [("authorization".to_owned(), format!("Bearer {token}"))]
                    .into_iter()
                    .collect(),
            );
        }
    }

    /// A line for each credential header that `request` goes without because its
    /// variable is not set. None when no variable is: a call without any sign-in can be
    /// meant so, and the 401 of one that needs it names them all.
    /// Each says how many of the signed-in calls had the header, when the bundle knows.
    pub(crate) fn unset_variables(&self, request: &Request) -> Vec<String> {
        let Credentials::Partly { set, missing } = &self.credentials else {
            return Vec::new();
        };
        if set.is_empty() {
            return Vec::new();
        }
        missing
            .iter()
            .filter(|(header, _)| !request.headers.iter().any(|(sent, _)| sent == *header))
            .map(|(header, variable)| {
                let enough = match self.bundle.auth.sent.get(header) {
                    Some(SentWith::Every) => " Every signed-in call of the capture had it.",
                    Some(SentWith::Part) => {
                        " Only some signed-in calls of the capture had it, for the others a part of the headers is enough."
                    }
                    None => "",
                };
                format!(
                    "{variable} is not set, so the call goes without the header {header}.{enough}"
                )
            })
            .collect()
    }

    /// The variables of the sign-in that are not set. None for a bundle with a call that
    /// signs in, which goes without them.
    pub(crate) fn unset(&self) -> Vec<String> {
        match &self.credentials {
            Credentials::Partly { missing, .. } if self.bundle.sign_in.is_none() => {
                missing.values().cloned().collect()
            }
            _ => Vec::new(),
        }
    }

    /// The sign-in of a request to `command`: the sign-in of the bundle or the
    /// one kept, the cookies the site set, and the session headers the command
    /// lists. Without a sign-in the call still goes: the call that signs in has
    /// none yet, a call behind none needs none, and the site answers the others
    /// with a 401 that names what to set. The variables that are set go without the
    /// ones that are not: not every call of a site carries every header it was sent.
    fn sign_in(&self, command: &CliCommand, url: &str) -> Vec<(String, String)> {
        let kept = self.kept.as_deref().map(KeptSignIn::kept);
        let cookies = kept
            .as_ref()
            .map(|kept| cookies_for(&kept.cookies, url, now()))
            .unwrap_or_default();
        let credentials = |found: &Record<String>| {
            found
                .iter()
                .filter(|(name, _)| !session_header(name) || command.session_headers.contains(name))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect::<Vec<_>>()
        };
        // What the sign-in call kept stands in for a sign-in of the bundle's own, and for
        // the part of one that is not set.
        let from_call = || kept.as_ref()?.headers.as_ref().map(credentials);
        let mut headers = match &self.credentials {
            Credentials::Headers(found) => credentials(found),
            Credentials::None => from_call().unwrap_or_default(),
            Credentials::Partly { set, .. } => {
                let mut headers = credentials(set);
                for (name, value) in from_call().unwrap_or_default() {
                    if !set.contains_key(&name) {
                        headers.push((name, value));
                    }
                }
                headers
            }
        };
        // The cookies the site set go along, unless the sign-in of the bundle brings its own.
        if !headers.iter().any(|(name, _)| name == "cookie") && !cookies.is_empty() {
            let cookie = cookies
                .iter()
                .map(|cookie| format!("{}={}", cookie.name, cookie.value))
                .collect::<Vec<_>>()
                .join("; ");
            headers.push(("cookie".to_owned(), cookie));
        }
        for name in &command.session_headers {
            if headers.iter().any(|(sent, _)| sent == name) {
                continue;
            }
            if let Some(value) = repeats(&cookies, name) {
                headers.push((name.clone(), value));
            }
        }
        headers
    }

    /// Makes the call that hands the CSRF pair out before a call that needs it
    /// and holds no pair yet. A first try that fails is left at that: the call
    /// goes out all the same and the site says what it misses.
    /// The pair counts as held only when its cookie goes with the call to `url`,
    /// as [`Runner::sign_in`] sends it.
    async fn fetch_csrf(&self, endpoint: &ApiEndpoint, url: &str) {
        let (Some(kept), Some(csrf)) = (&self.kept, &self.bundle.csrf) else {
            return;
        };
        let held = kept.kept();
        let live = cookies_for(&held.cookies, url, now());
        let lacks = endpoint
            .command
            .session_headers
            .iter()
            .any(|name| session_header(name) && repeats(&live, name).is_none());
        if !lacks {
            return;
        }
        // `check` made sure at load that the bundle has the command.
        let hand_out = self
            .bundle
            .endpoint(csrf)
            .expect("the csrf names a command");
        let Ok(request) = self.plan(hand_out, &Record::new()) else {
            return;
        };
        let reply = self.transport.send(&request).await;
        kept.keep_cookies(&reply, &request.url);
    }
}

impl Credentials {
    /// Reads the sign-in the bundle's `auth` names. `dir` is the bundle's folder,
    /// where `auth.file` lives, and `origin` the bundle's origin: a file made for
    /// another scheme, host or port is refused. `env` is the environment, which a
    /// test can hand in.
    pub fn load(
        auth: &Auth,
        dir: &Path,
        origin: &str,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, LoadError> {
        Ok(match auth.mode {
            AuthMode::None => Self::None,
            AuthMode::Env => env_sign_in(auth, env),
            AuthMode::File => {
                let path = dir.join(auth.file.as_deref().unwrap_or_default());
                let file = read_sign_in_file(&path)?;
                let made = file.origin.as_deref().unwrap_or("no origin");
                if !same_origin(made, origin) {
                    return Err(LoadError {
                        path,
                        message: format!(
                            "it was made for {made}, not for {origin}. Export the bundle again with your sign-in included"
                        ),
                    });
                }
                if file.headers.is_empty() {
                    return Err(LoadError {
                        path,
                        message: "it holds no headers".to_owned(),
                    });
                }
                Self::Headers(file.headers)
            }
        })
    }
}

/// The value of every variable of `auth.env`, and the names of the ones not set.
fn env_sign_in(auth: &Auth, env: impl Fn(&str) -> Option<String>) -> Credentials {
    let mut set = Record::new();
    let mut missing = Record::new();
    for (header, variable) in auth.env.iter().flatten() {
        // An empty variable holds no sign-in.
        match env(variable).filter(|value| !value.is_empty()) {
            Some(value) => set.insert(header.clone(), value),
            None => missing.insert(header.clone(), variable.clone()),
        };
    }
    if missing.is_empty() {
        Credentials::Headers(set)
    } else {
        Credentials::Partly { set, missing }
    }
}

/// The file of `auth.mode` `file`: what one export saw of the sign-in. A runner
/// writes the same shape after the call that signs in.
#[derive(Serialize, Deserialize)]
struct SignInFile {
    /// The origin the sign-in is for. A file without one is for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
    #[serde(default)]
    headers: Record<String>,
    #[serde(default)]
    cookies: Vec<Cookie>,
}

/// The answer of the sign-in as it is shown: its JSON with every text value as
/// `****`, so a token of any shape stays out of the terminal and the model. Numbers,
/// bools and the field names stay. `None` for an answer that is no JSON, which is not
/// shown.
fn masked_sign_in(body: &str) -> Option<String> {
    fn mask(value: &mut Value) {
        match value {
            Value::String(text) => "****".clone_into(text),
            Value::Array(items) => items.iter_mut().for_each(mask),
            Value::Object(fields) => fields.values_mut().for_each(mask),
            _ => {}
        }
    }
    match serde_json::from_str::<Value>(body) {
        Ok(mut value) => {
            mask(&mut value);
            Some(value.to_string())
        }
        Err(_) => body.trim().is_empty().then(String::new),
    }
}

/// What a field of a sign-in answer is called, whatever its case and its `-` or `_`.
const TOKEN_NAMES: &[&str] = &["accesstoken", "token", "idtoken", "authtoken", "jwt"];

/// The token in the answer `body` of a sign-in call: the field the bundle names, or
/// else the first field whose name reads as a token. The answer may carry a line
/// after its JSON, so only its start is read. A field that is no text, or is empty,
/// holds no token.
fn token_of(body: &str, pointer: Option<&str>) -> Option<String> {
    let start = body.find(['{', '['])?;
    let value = serde_json::Deserializer::from_str(&body[start..])
        .into_iter::<Value>()
        .next()?
        .ok()?;
    let found = match pointer {
        Some(pointer) => pointer
            .split('/')
            .filter(|part| !part.is_empty())
            .try_fold(&value, Value::get),
        None => token_field(&value).or_else(|| {
            ["data", "result"]
                .iter()
                .filter_map(|key| value.get(key))
                .find_map(token_field)
        }),
    };
    found
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
}

/// The first field of the object whose name reads as a token and whose value is a
/// text, in the order [`TOKEN_NAMES`] gives.
fn token_field(value: &Value) -> Option<&Value> {
    let fields = value.as_object()?;
    TOKEN_NAMES.iter().find_map(|name| {
        fields
            .iter()
            .find(|(key, value)| reads_as(key) == *name && value.is_string())
            .map(|(_, value)| value)
    })
}

/// `key` as lower case letters and digits, so that `access_token` and `accessToken` are one name.
pub(crate) fn reads_as(key: &str) -> String {
    key.chars()
        .filter(char::is_ascii_alphanumeric)
        .flat_map(char::to_lowercase)
        .collect()
}

fn read_sign_in_file(path: &Path) -> Result<SignInFile, LoadError> {
    let failed = |message: String| LoadError {
        path: path.to_owned(),
        message,
    };
    let text = std::fs::read_to_string(path)
        .map_err(|error| failed(format!("cannot read it: {error}")))?;
    if !owner_only(path) {
        let remedy = if cfg!(windows) {
            "Export the site again"
        } else {
            "Run chmod 600 on it"
        };
        return Err(failed(format!("other users can read it. {remedy}")));
    }
    let file: SignInFile = serde_json::from_str(&text).map_err(|error| {
        // The text of the error can quote a value.
        failed(format!(
            "not a sign-in file: line {} does not fit",
            error.line().max(1)
        ))
    })?;
    Ok(file)
}

/// Whether only the owner can read the file.
#[cfg(unix)]
fn owner_only(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).is_ok_and(|meta| meta.permissions().mode() & 0o077 == 0)
}

#[cfg(windows)]
fn owner_only(path: &Path) -> bool {
    rever_core::windows_rights::is_for_user_alone(path).is_ok_and(|alone| alone)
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
pub(crate) fn session_header(name: &str) -> bool {
    name.contains("csrf") || name.contains("xsrf")
}

/// The JSON body of the command with every flag that has a value, each at the type
/// it goes out as: the one the bundle states or, for a field that was seen with several,
/// the one of the value given. `None` when the command has no JSON field or no flag was
/// given.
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
                let value = match endpoint.json_types.get(name) {
                    Some(stated) => json_value(*stated, name, text)?,
                    None if param.has_one_type() => {
                        json_value(JsonType::of(param.kind), name, text)?
                    }
                    None => param.json_value(text).ok_or_else(|| {
                        let types = json_types(endpoint, name, param).join(" or ");
                        CallError::Refused(format!("{name} must have JSON type {types}."))
                    })?,
                };
                object.insert(name.clone(), value);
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
        JsonType::Null => match text {
            "null" => Ok(Value::Null),
            _ => Err(CallError::Refused(format!(
                "{name} must have JSON type null."
            ))),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rever_cli_spec::cli_spec::{CapturedCall, CliBody, CliParam, CliParamKind};
    use rever_cli_spec::shelf::Shelf;
    use rever_core::call_kind::CallKind;
    use rstest::rstest;
    use serde_json::json;

    use super::*;
    use crate::folder::Export;
    use crate::test_support::{
        bundle as fixture, bundle_with, endpoint, flags as values, ok, runner,
    };

    /// The origin of the fixture bundle.
    const ORIGIN: &str = "https://api.shop.test";

    fn failed(error: &str) -> Reply {
        Reply {
            error: Some(error.to_owned()),
            ..Reply::default()
        }
    }

    fn file_auth(file: &str) -> Auth {
        Auth {
            mode: AuthMode::File,
            file: Some(file.to_owned()),
            ..Auth::default()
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

    mod kept_sign_in {
        use crate::test_support::BUNDLE;

        use super::*;

        /// A token as a site hands one out: masked wherever a runner prints it.
        const TOKEN: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.c2lnbmF0dXJl";
        const LOGIN_ANSWER: &str = concat!(
            r#"{"accessToken":""#,
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.c2lnbmF0dXJl",
            r#"","user":{"id":"u1"}}"#
        );
        const BY_NAME: &str = r#"{ "command": "post-api-items" }"#;

        /// The fixture with writes on, no sign-in of its own, and `post-api-items`
        /// as the call that signs in.
        fn signing_in(sign_in: &str) -> ApiBundle {
            let mut value: Value = serde_json::from_str(BUNDLE).expect("the fixture is JSON");
            value["writes"] = json!(true);
            value["auth"] = json!({ "mode": "none" });
            value["signIn"] = serde_json::from_str(sign_in).expect("a sign-in");
            ApiBundle::from_json(&value.to_string()).expect("a bundle")
        }

        /// The site: the sign-in call (a POST) answers `login`, every other call `read`.
        struct Site {
            login: Reply,
            read: Reply,
            sent: Mutex<Vec<Request>>,
        }

        impl Site {
            fn new(status: u16, login: &str) -> Arc<Self> {
                Arc::new(Self {
                    login: Reply {
                        status,
                        ..ok(login)
                    },
                    read: ok(""),
                    sent: Mutex::new(Vec::new()),
                })
            }
        }

        impl Transport for Site {
            fn send<'a>(&'a self, request: &'a Request) -> BoxFuture<'a, Reply> {
                Box::pin(async move {
                    self.sent
                        .lock()
                        .expect("not poisoned")
                        .push(request.clone());
                    match request.method.as_str() {
                        "POST" => self.login.clone(),
                        _ => self.read.clone(),
                    }
                })
            }
        }

        /// A runner of `bundle` that keeps its sign-in in memory, on a site where the
        /// sign-in call answers `login` with 200.
        fn signed_in(bundle: ApiBundle, login: &'static str) -> (Runner, Arc<Site>) {
            let site = Site::new(200, login);
            (keeping(bundle, Credentials::None, site.clone()), site)
        }

        /// A runner that keeps its sign-in in memory.
        fn keeping(bundle: ApiBundle, credentials: Credentials, site: Arc<Site>) -> Runner {
            Runner::new(bundle, credentials, site)
                .keeping_sign_in(Some(Arc::new(KeptSignIn::in_file(None))))
        }

        /// The sign-in call, then a read behind the sign-in.
        async fn sign_in_then_read(runner: &Runner) {
            runner
                .call(&runner.bundle().endpoints[1], &values(&[]))
                .await
                .expect("the sign-in call answers");
            runner
                .call(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect("the read answers");
        }

        /// The `authorization` header of each request the site got, in order.
        fn authorizations(site: &Site) -> Vec<Option<String>> {
            site.sent
                .lock()
                .expect("not poisoned")
                .iter()
                .map(|request| {
                    request
                        .headers
                        .iter()
                        .find(|(name, _)| name == "authorization")
                        .map(|(_, value)| value.clone())
                })
                .collect()
        }

        #[tokio::test]
        async fn the_sign_in_call_keeps_its_token_for_the_calls_behind_the_sign_in() {
            let (runner, site) = signed_in(signing_in(BY_NAME), LOGIN_ANSWER);
            sign_in_then_read(&runner).await;
            assert_eq!(
                authorizations(&site),
                [None, Some(format!("Bearer {TOKEN}"))]
            );
        }

        /// The fixture with `writes`, no sign-in of its own, and its write command
        /// sent as `method` to `path` named as the call that signs in, plus a second
        /// write command.
        fn signing_in_at(method: &str, path: &str, writes: bool) -> ApiBundle {
            let mut value: Value = serde_json::from_str(BUNDLE).expect("the fixture is JSON");
            value["writes"] = json!(writes);
            value["auth"] = json!({ "mode": "none" });
            value["signIn"] = serde_json::from_str(BY_NAME).expect("a sign-in");
            value["endpoints"][1]["command"]["method"] = json!(method);
            value["endpoints"][1]["command"]["path"] = json!(path);
            let mut other = value["endpoints"][1].clone();
            other["command"]["name"] = json!("post-api-other");
            value["endpoints"]
                .as_array_mut()
                .expect("endpoints")
                .push(other);
            ApiBundle::from_json(&value.to_string()).expect("a bundle")
        }

        #[rstest]
        #[case::a_login("POST", "/api/auth/login")]
        #[case::a_signin("POST", "/signin")]
        #[case::a_sign_in_with_a_dash("POST", "/api/sign-in")]
        #[case::a_log_in_with_a_dash_and_a_trailing_slash("POST", "/api/log-in/")]
        #[tokio::test]
        async fn a_post_to_a_login_or_a_signin_runs_while_writes_are_off(
            #[case] method: &str,
            #[case] path: &str,
        ) {
            let site = Site::new(200, LOGIN_ANSWER);
            let runner = Runner::new(
                signing_in_at(method, path, false),
                Credentials::None,
                site.clone(),
            );

            runner
                .call(&runner.bundle().endpoints[1], &values(&[]))
                .await
                .expect("the sign-in is not held by the write gate");
            assert_eq!(
                failure(
                    runner
                        .call(&runner.bundle().endpoints[2], &values(&[]))
                        .await
                        .expect_err("held")
                ),
                "writes disabled for this CLI. Set \"writes\": true in the bundle to allow it."
            );
            assert_eq!(site.sent.lock().expect("not poisoned").len(), 1);
        }

        #[rstest]
        #[case::a_put_to_a_login("PUT", "/api/auth/login")]
        #[case::a_patch_to_a_login("PATCH", "/api/login")]
        #[case::a_session("POST", "/api/session")]
        #[case::an_auth("POST", "/api/auth")]
        #[case::a_token("POST", "/oauth/token")]
        #[case::a_path_that_says_nothing_of_a_sign_in("POST", "/api/items")]
        #[case::a_call_behind_a_login("POST", "/api/login/delete")]
        #[case::a_login_in_the_middle("POST", "/login/otp/resend")]
        #[case::a_dot_segment_past_a_signin("POST", "/signin/../admin")]
        #[case::a_dot_segment_before_a_login("POST", "/admin/delete/../login")]
        #[case::an_encoded_dot_segment("POST", "/admin/%2E%2E/login")]
        #[case::an_encoded_slash("POST", "/admin%2Fdelete/login")]
        #[case::an_encoded_backslash("POST", "/admin%5cdelete/login")]
        #[case::a_login_after_a_fragment("POST", "/api/items#/login")]
        #[case::a_login_after_a_query("POST", "/api/items?/login")]
        #[tokio::test]
        async fn any_other_sign_in_follows_writes(#[case] method: &str, #[case] path: &str) {
            let site = Site::new(200, LOGIN_ANSWER);
            let off = Runner::new(
                signing_in_at(method, path, false),
                Credentials::None,
                site.clone(),
            );
            assert_eq!(
                failure(
                    off.call(&off.bundle().endpoints[1], &values(&[]))
                        .await
                        .expect_err("held while writes are off")
                ),
                "writes disabled for this CLI. Set \"writes\": true in the bundle to allow it."
            );
            assert!(site.sent.lock().expect("not poisoned").is_empty());

            let on = Runner::new(
                signing_in_at(method, path, true),
                Credentials::None,
                site.clone(),
            );
            on.call(&on.bundle().endpoints[1], &values(&[]))
                .await
                .expect("runs once writes are on");
            assert_eq!(site.sent.lock().expect("not poisoned").len(), 1);
        }

        #[rstest]
        #[case::two_dots("..")]
        #[case::one_dot(".")]
        #[case::encoded_dots("%2e%2e")]
        #[case::a_slash("a/b")]
        #[case::a_backslash("a\\b")]
        #[tokio::test]
        async fn a_path_value_cannot_walk_the_sign_in_to_another_path(#[case] given: &str) {
            let mut bundle = signing_in_at("POST", "/api/{tenant}/login", false);
            let param = bundle.endpoints[0].command.params["id0"];
            bundle.endpoints[1]
                .command
                .params
                .insert("tenant".to_owned(), param);
            let site = Site::new(200, LOGIN_ANSWER);
            let runner = Runner::new(bundle, Credentials::None, site.clone());

            assert_eq!(
                failure(
                    runner
                        .call(&runner.bundle().endpoints[1], &values(&[("tenant", given)]))
                        .await
                        .expect_err("held")
                ),
                "writes disabled for this CLI. Set \"writes\": true in the bundle to allow it."
            );
            assert!(site.sent.lock().expect("not poisoned").is_empty());
            runner
                .call(
                    &runner.bundle().endpoints[1],
                    &values(&[("tenant", "acme")]),
                )
                .await
                .expect("a plain value signs in");
            assert_eq!(site.sent.lock().expect("not poisoned").len(), 1);
        }

        #[tokio::test]
        async fn the_token_is_never_printed() {
            let (runner, _) = signed_in(signing_in(BY_NAME), LOGIN_ANSWER);
            let answer = runner
                .call(&runner.bundle().endpoints[1], &values(&[]))
                .await
                .expect("the sign-in call answers");
            assert_eq!(
                answer.body,
                r#"{"accessToken":"****","user":{"id":"****"}}"#
            );
            assert_eq!(answer.notes, Vec::<String>::new());
        }

        #[tokio::test]
        async fn a_sign_in_answer_shows_no_text_value_of_any_shape() {
            let answer = r#"{"session":"sess_9f8e7d6c5b4a","user":{"id":"u1","roles":["admin"]},"expiresIn":3600,"ok":true}"#;
            let (runner, _) = signed_in(signing_in(BY_NAME), answer);

            let shown = runner
                .call(&runner.bundle().endpoints[1], &values(&[]))
                .await
                .expect("the sign-in call answers");

            assert_eq!(shown.status, 200);
            assert_eq!(
                serde_json::from_str::<Value>(&shown.body).expect("the masked answer is JSON"),
                json!({"session":"****","user":{"id":"****","roles":["****"]},"expiresIn":3600,"ok":true})
            );
        }

        #[tokio::test]
        async fn a_redirect_of_the_sign_in_is_named_by_its_path_alone() {
            let mut site = Site::new(302, "");
            Arc::get_mut(&mut site).expect("one owner").login.led_to =
                Some("https://a.test/home;s=0A1B2C?ticket=ST-1#x".to_owned());
            let runner = keeping(signing_in(BY_NAME), Credentials::None, site);

            let answer = runner
                .call(&runner.bundle().endpoints[1], &values(&[]))
                .await
                .expect("the sign-in call answers");

            assert_eq!(answer.led_to.as_deref(), Some("https://a.test/home"));
        }

        #[tokio::test]
        async fn a_sign_in_answer_that_is_no_json_is_not_printed() {
            let (runner, _) = signed_in(signing_in(BY_NAME), "token=sess_9f8e7d6c5b4a");

            let answer = runner
                .call(&runner.bundle().endpoints[1], &values(&[]))
                .await
                .expect("the sign-in call answers");

            assert_eq!(answer.body, "");
            assert_eq!(
                answer.notes,
                ["The answer of the sign-in is not JSON and is not shown."]
            );
        }

        #[tokio::test]
        async fn a_sign_in_call_that_the_site_refuses_keeps_nothing() {
            let bundle = signing_in(BY_NAME);
            let site = Site::new(401, r#"{"error":"bad_password"}"#);
            let runner = keeping(bundle, Credentials::None, site.clone());
            sign_in_then_read(&runner).await;
            assert_eq!(authorizations(&site), [None, None]);
        }

        #[tokio::test]
        async fn a_sign_in_answer_without_a_token_keeps_nothing() {
            let (runner, site) = signed_in(signing_in(BY_NAME), r#"{"user":{"id":"u1"}}"#);
            sign_in_then_read(&runner).await;
            assert_eq!(authorizations(&site), [None, None]);
        }

        #[tokio::test]
        async fn the_bundle_may_name_the_field_of_the_token() {
            let bundle = signing_in(r#"{ "command": "post-api-items", "token": "/data/key" }"#);
            let answer: &str = concat!(
                r#"{"accessToken":""#,
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJvdGhlciJ9.c2lnbmF0dXJl",
                r#"","data":{"key":""#,
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.c2lnbmF0dXJl",
                r#""}}"#
            );
            let (runner, site) = signed_in(bundle, answer);
            sign_in_then_read(&runner).await;
            assert_eq!(
                authorizations(&site),
                [None, Some(format!("Bearer {TOKEN}"))]
            );
        }

        #[tokio::test]
        async fn a_sign_in_given_to_the_runner_comes_before_the_kept_one() {
            let given = Credentials::Headers(
                [("authorization".to_owned(), "Bearer given".to_owned())]
                    .into_iter()
                    .collect(),
            );
            let site = Site::new(200, LOGIN_ANSWER);
            let runner = keeping(signing_in(BY_NAME), given, site.clone());
            sign_in_then_read(&runner).await;
            assert_eq!(
                authorizations(&site),
                [
                    Some("Bearer given".to_owned()),
                    Some("Bearer given".to_owned())
                ]
            );
        }

        #[tokio::test]
        async fn a_variable_that_is_set_is_sent_and_the_kept_sign_in_fills_the_rest() {
            let partly = Credentials::Partly {
                set: values(&[("cookie", "sid=given")]),
                missing: values(&[
                    ("authorization", "REVER_API_AUTHORIZATION"),
                    ("x-session-id", "REVER_API_X_SESSION_ID"),
                ]),
            };
            let mut site = Site::new(200, LOGIN_ANSWER);
            Arc::get_mut(&mut site)
                .expect("one owner")
                .login
                .set_cookies = sets(&["sid=kept; Path=/"]);
            let runner = keeping(signing_in(BY_NAME), partly, site.clone());
            sign_in_then_read(&runner).await;
            let sent: Vec<(Option<String>, Option<String>, usize)> = requests(&site)
                .iter()
                .map(|request| {
                    (
                        header(request, "cookie"),
                        header(request, "authorization"),
                        runner.unset_variables(request).len(),
                    )
                })
                .collect();
            let cookie = Some("sid=given".to_owned());
            assert_eq!(
                sent,
                [
                    (cookie.clone(), None, 2),
                    // The token of the call fills the header, so only one is missing.
                    (cookie, Some(format!("Bearer {TOKEN}")), 1),
                ]
            );
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn the_kept_sign_in_is_written_beside_the_bundle_for_the_next_run() {
            use std::os::unix::fs::PermissionsExt as _;
            let scratch = Scratch::new();
            let file = scratch.0.join("sign-in.json");
            let (runner, _) = signed_in(signing_in(BY_NAME), LOGIN_ANSWER);
            let runner =
                runner.keeping_sign_in(Some(Arc::new(KeptSignIn::read(file.clone(), ORIGIN))));
            sign_in_then_read(&runner).await;
            let text = std::fs::read_to_string(&file).expect("the file is there");
            let mode = std::fs::metadata(&file)
                .expect("the file is there")
                .permissions()
                .mode();
            assert_eq!(
                (
                    text.contains(&format!(r#""authorization": "Bearer {TOKEN}""#)),
                    mode & 0o777,
                ),
                (true, 0o600)
            );

            // The next run of the command line starts with it.
            let (next, site) = signed_in(signing_in(BY_NAME), LOGIN_ANSWER);
            let next = next.keeping_sign_in(Some(Arc::new(KeptSignIn::read(file, ORIGIN))));
            next.call(&next.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect("the read answers");
            assert_eq!(authorizations(&site), [Some(format!("Bearer {TOKEN}"))]);
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn a_sign_in_kept_for_another_origin_is_not_sent() {
            let scratch = Scratch::new();
            let file = scratch.file(
                "sign-in.json",
                r#"{ "origin": "http://api.shop.test", "headers": { "authorization": "Bearer old" },
                     "cookies": [{ "name": "sid", "value": "old", "path": "/" }] }"#,
                0o600,
            );
            let (next, site) = signed_in(signing_in(BY_NAME), LOGIN_ANSWER);
            let next = next.keeping_sign_in(Some(Arc::new(KeptSignIn::read(file, ORIGIN))));

            next.call(&next.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect("the read answers");

            let sent = requests(&site);
            assert_eq!(
                (
                    header(&sent[0], "authorization"),
                    header(&sent[0], "cookie")
                ),
                (None, None)
            );
        }

        /// `Set-Cookie` headers of an answer.
        fn sets(cookies: &[&str]) -> Vec<String> {
            cookies.iter().map(|value| (*value).to_owned()).collect()
        }

        /// The header `name` of `request`, when it carries it.
        fn header(request: &Request, name: &str) -> Option<String> {
            request
                .headers
                .iter()
                .find(|(sent, _)| sent == name)
                .map(|(_, value)| value.clone())
        }

        fn requests(site: &Site) -> Vec<Request> {
            site.sent.lock().expect("not poisoned").clone()
        }

        #[tokio::test]
        async fn a_cookie_the_site_sets_goes_with_the_calls_behind_it() {
            let mut site = Site::new(200, LOGIN_ANSWER);
            Arc::get_mut(&mut site)
                .expect("one owner")
                .login
                .set_cookies = sets(&["sid=abc; Path=/; HttpOnly", "theme=dark; Max-Age=0"]);
            let runner = keeping(signing_in(BY_NAME), Credentials::None, site.clone());
            sign_in_then_read(&runner).await;
            // A cookie that ends at once is not kept.
            let cookies: Vec<Option<String>> = requests(&site)
                .iter()
                .map(|request| header(request, "cookie"))
                .collect();
            assert_eq!(cookies, [None, Some("sid=abc".to_owned())]);
        }

        #[tokio::test]
        async fn a_cookie_goes_only_where_its_path_secure_and_expires_let_it() {
            let mut site = Site::new(200, LOGIN_ANSWER);
            Arc::get_mut(&mut site)
                .expect("one owner")
                .login
                .set_cookies = sets(&[
                "sid=abc; Path=/; Secure; HttpOnly",
                "admin=1; Path=/admin",
                "old=1; Path=/; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
                "late=1; path=/api; expires=Fri, 01-Jan-2100 00:00:00 GMT",
            ]);
            let runner = keeping(signing_in(BY_NAME), Credentials::None, site.clone());
            sign_in_then_read(&runner).await;
            // The read goes to /api/product/7 over https: the longest path first.
            assert_eq!(
                header(&requests(&site)[1], "cookie").as_deref(),
                Some("late=1; sid=abc")
            );
        }

        #[test]
        fn a_set_cookie_header_keeps_its_path_secure_flag_and_end() {
            let url = Url::parse("http://127.0.0.1:8202/api/auth/login").expect("a URL");
            // 2023-11-14, after the 2015 date below.
            let now = 1_700_000_000;
            let cookie = |header| set_cookie(header, &url, now).expect("a cookie");
            let plain = cookie("sid=abc");
            assert_eq!(
                (plain.path.as_str(), plain.secure, plain.expires),
                ("/api/auth", false, None)
            );
            let set = cookie(
                "sid=abc; Secure; Path=/api; Max-Age=60; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
            );
            assert_eq!(
                (set.path.as_str(), set.secure, set.expires),
                ("/api", true, Some(1_700_000_060))
            );
            for ended in [
                "sid=abc; Max-Age=0",
                "sid=abc; Max-Age=-5",
                "sid=abc; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
                // The RFC 850 form with a two-digit year, which some servers send to
                // delete a cookie, and any other date that does not read.
                "sid=abc; Expires=Thu, 01-Jan-70 00:00:01 GMT",
                "sid=abc; Expires=soon",
                "sid=; Max-Age=0; Path=/",
            ] {
                assert!(cookie(ended).ended(now), "{ended}");
            }
            // An empty value is a value and stays.
            let empty = cookie("flag=; Path=/");
            assert_eq!((empty.value.as_str(), empty.ended(now)), ("", false));
            assert_eq!(
                cookie("sid=abc; Expires=Fri, 01-Jan-2100 00:00:00 GMT").expires,
                Some(4_102_444_800)
            );
            assert!(set_cookie("no pair here", &url, now).is_none());
        }

        #[test]
        fn a_cookie_goes_below_its_path_to_a_secure_origin_before_it_ends() {
            let cookie = Cookie {
                name: "sid".to_owned(),
                value: "abc".to_owned(),
                path: "/api".to_owned(),
                secure: true,
                expires: Some(2_000),
            };
            let goes = |url: &str, now| cookie.goes_to(&Url::parse(url).expect("a URL"), now);
            assert!(goes("https://a.test/api", 1_000));
            assert!(goes("https://a.test/api/items", 1_000));
            assert!(!goes("https://a.test/apis", 1_000), "not a path below");
            assert!(!goes("https://a.test/", 1_000));
            assert!(!goes("http://a.test/api", 1_000), "secure over http");
            assert!(
                goes("http://127.0.0.1:8202/api", 1_000),
                "loopback counts as secure"
            );
            assert!(goes("http://localhost:8202/api", 1_000));
            assert!(!goes("https://a.test/api", 2_000), "ended");
        }

        #[tokio::test]
        async fn a_cookie_the_site_takes_back_is_dropped() {
            let answer = |body: &str, cookies: &[&str]| Reply {
                set_cookies: sets(cookies),
                ..ok(body)
            };
            let site = Arc::new(Site {
                login: answer(LOGIN_ANSWER, &["sid=abc; Path=/"]),
                read: answer("", &["sid=; Max-Age=0; Path=/"]),
                sent: Mutex::new(Vec::new()),
            });
            let runner = keeping(signing_in(BY_NAME), Credentials::None, site.clone());
            sign_in_then_read(&runner).await;
            runner
                .call(&runner.bundle().endpoints[0], &values(&[("id0", "8")]))
                .await
                .expect("the second read answers");
            let cookies: Vec<Option<String>> = requests(&site)
                .iter()
                .map(|request| header(request, "cookie"))
                .collect();
            assert_eq!(cookies, [None, Some("sid=abc".to_owned()), None]);
        }

        #[tokio::test]
        async fn a_csrf_header_repeats_the_cookie_of_its_name() {
            // The sign-in call of the fixture lists `x-csrf-token`.
            let mut site = Site::new(200, LOGIN_ANSWER);
            Arc::get_mut(&mut site)
                .expect("one owner")
                .login
                .set_cookies = sets(&["csrf-8202=T1; Path=/"]);
            let runner = keeping(signing_in(BY_NAME), Credentials::None, site.clone());
            for _ in 0..2 {
                runner
                    .call(&runner.bundle().endpoints[1], &values(&[]))
                    .await
                    .expect("a sign-in answers");
            }
            let sent = requests(&site);
            assert_eq!(
                (
                    header(&sent[0], "x-csrf-token"),
                    header(&sent[1], "cookie"),
                    header(&sent[1], "x-csrf-token"),
                ),
                (None, Some("csrf-8202=T1".to_owned()), Some("T1".to_owned()))
            );
        }

        #[test]
        fn a_csrf_header_with_an_underscore_repeats_the_same_cookie() {
            let cookie = Cookie {
                name: "csrf-8202".to_owned(),
                value: "T1".to_owned(),
                path: "/".to_owned(),
                secure: false,
                expires: None,
            };
            for header in ["x-csrf-token", "csrf_token", "x_csrf_token"] {
                assert_eq!(
                    repeats(&[&cookie], header).as_deref(),
                    Some("T1"),
                    "{header}"
                );
            }
            assert_eq!(repeats(&[&cookie], "x_xsrf_token"), None);
        }

        #[tokio::test]
        async fn a_csrf_cookie_of_another_path_is_not_held_for_the_call() {
            let mut value: Value = serde_json::from_str(BUNDLE).expect("the fixture is JSON");
            value["writes"] = json!(true);
            value["auth"] = json!({ "mode": "none" });
            value["signIn"] = serde_json::from_str(BY_NAME).expect("a sign-in");
            value["csrf"] = json!("get-api-product-id0");
            value["endpoints"][0]["command"]["path"] = json!("/api/auth/csrf");
            value["endpoints"][0]["command"]["params"] = json!({});
            let bundle = ApiBundle::from_json(&value.to_string()).expect("a bundle");
            // The post sets the pair under /auth, which a call to /api/items never gets.
            let mut site = Site::new(200, LOGIN_ANSWER);
            Arc::get_mut(&mut site)
                .expect("one owner")
                .login
                .set_cookies = sets(&["csrf-8202=T1; Path=/auth"]);
            let runner = keeping(bundle, Credentials::None, site.clone());
            for _ in 0..2 {
                runner
                    .call(&runner.bundle().endpoints[1], &values(&[]))
                    .await
                    .expect("a sign-in answers");
            }
            let methods: Vec<String> = requests(&site)
                .iter()
                .map(|request| request.method.clone())
                .collect();
            // So the second post asks for the pair again instead of going without it.
            assert_eq!(methods, ["GET", "POST", "GET", "POST"]);
        }

        #[tokio::test]
        async fn the_call_that_hands_out_the_csrf_pair_is_made_first_and_once() {
            // The read of the fixture keeps no flag here and stands in for the
            // call that hands the pair out.
            let mut value: Value = serde_json::from_str(BUNDLE).expect("the fixture is JSON");
            value["writes"] = json!(true);
            value["auth"] = json!({ "mode": "none" });
            value["signIn"] = serde_json::from_str(BY_NAME).expect("a sign-in");
            value["csrf"] = json!("get-api-product-id0");
            value["endpoints"][0]["command"]["path"] = json!("/api/auth/csrf");
            value["endpoints"][0]["command"]["params"] = json!({});
            let bundle = ApiBundle::from_json(&value.to_string()).expect("a bundle");
            let mut site = Site::new(200, LOGIN_ANSWER);
            Arc::get_mut(&mut site).expect("one owner").read.set_cookies =
                sets(&["csrf-8202=T1; Path=/"]);
            let runner = keeping(bundle, Credentials::None, site.clone());
            for _ in 0..2 {
                runner
                    .call(&runner.bundle().endpoints[1], &values(&[]))
                    .await
                    .expect("a sign-in answers");
            }
            let sent = requests(&site);
            let called: Vec<(&str, &str)> = sent
                .iter()
                .map(|request| {
                    (
                        request.method.as_str(),
                        request.url.trim_start_matches("https://api.shop.test"),
                    )
                })
                .collect();
            assert_eq!(
                called,
                [
                    ("GET", "/api/auth/csrf"),
                    ("POST", "/api/items"),
                    ("POST", "/api/items")
                ]
            );
            let csrf = |request: &Request| header(request, "x-csrf-token");
            assert_eq!(
                (csrf(&sent[0]), csrf(&sent[1]), csrf(&sent[2])),
                (None, Some("T1".to_owned()), Some("T1".to_owned()))
            );
        }

        #[tokio::test]
        async fn a_call_the_write_gate_holds_sends_no_csrf_call_first() {
            let mut value: Value = serde_json::from_str(BUNDLE).expect("the fixture is JSON");
            value["auth"] = json!({ "mode": "none" });
            value["signIn"] = serde_json::from_str(BY_NAME).expect("a sign-in");
            value["csrf"] = json!("get-api-product-id0");
            value["endpoints"][0]["command"]["path"] = json!("/api/auth/csrf");
            value["endpoints"][0]["command"]["params"] = json!({});
            let bundle = ApiBundle::from_json(&value.to_string()).expect("a bundle");
            let site = Site::new(200, LOGIN_ANSWER);
            let runner = keeping(bundle, Credentials::None, site.clone());

            let error = runner
                .call(&runner.bundle().endpoints[1], &values(&[]))
                .await
                .expect_err("held");

            assert!(matches!(error, CallError::WritesDisabled(_)), "{error:?}");
            assert!(requests(&site).is_empty(), "{:?}", requests(&site));
        }

        #[tokio::test]
        async fn a_401_of_a_bundle_with_a_sign_in_call_names_that_call() {
            let mut site = Site::new(200, LOGIN_ANSWER);
            Arc::get_mut(&mut site).expect("one owner").read = Reply {
                status: 401,
                ..ok(r#"{"error":"unauthenticated"}"#)
            };
            let runner = Runner::new(signing_in(BY_NAME), Credentials::None, site.clone());
            let answer = runner
                .call(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect("the read answers");
            assert_eq!(
                answer.notes,
                [
                    "The sign-in is missing or has expired. Call `post-api-items` once and the calls behind the sign-in carry it."
                ]
            );
            // The one of the export goes first, so another sign-in call would not help.
            let mut bundle = signing_in(BY_NAME);
            bundle.auth = file_auth("secrets.json");
            let stale = Credentials::Headers(values(&[("cookie", "sid=old")]));
            let runner = Runner::new(bundle, stale, site);
            let answer = runner
                .call(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect("the read answers");
            assert_eq!(
                answer.notes,
                [
                    "The sign-in in secrets.json is missing or has expired. Export the bundle again with your sign-in included."
                ]
            );
        }

        /// A form login: the site answers with a cookie and a way to a page, and with no JSON.
        #[tokio::test]
        async fn the_cookie_of_a_sign_in_without_json_goes_with_the_next_calls() {
            let site = Arc::new(Site {
                login: Reply {
                    status: 303,
                    set_cookies: sets(&["sid=s3cr3t; Path=/; HttpOnly"]),
                    ..ok("")
                },
                read: ok("{}"),
                sent: Mutex::new(Vec::new()),
            });
            let runner = keeping(signing_in(BY_NAME), Credentials::None, site.clone());
            let shown = runner
                .call(&runner.bundle().endpoints[1], &values(&[]))
                .await
                .expect("the sign-in call answers");
            assert_eq!(shown.status, 303);
            assert!(!format!("{shown:?}").contains("s3cr3t"), "{shown:?}");
            runner
                .call(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect("the read answers");
            let sent = requests(&site);
            assert_eq!((sent[0].signs_in, sent[1].signs_in), (true, false));
            assert_eq!(header(&sent[1], "cookie").as_deref(), Some("sid=s3cr3t"));
        }
    }

    /// A command that its file calls a read, with a query flag `q`.
    fn asked(method: &str, path: &str) -> Value {
        let mut asked = endpoint("ask-it", method, path);
        asked["command"]["query"] = json!({ "q": { "kind": "string", "required": false } });
        asked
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

        /// The User-Agent a read sends when the bundle's `headers` are `headers`: the
        /// one the user set, or the curl script's for a bundle that names none.
        #[rstest]
        #[case::an_old_bundle_without_headers(json!({}), "rever-api")]
        #[case::the_user_set_one(json!({ "User-Agent": "my-tool/1.0" }), "my-tool/1.0")]
        fn a_call_sends_the_user_agent_of_the_bundle_or_the_default(
            #[case] headers: Value,
            #[case] sent: &str,
        ) {
            let mut value: Value =
                serde_json::from_str(crate::test_support::BUNDLE).expect("the fixture is JSON");
            value["headers"] = headers;
            let bundle = ApiBundle::from_json(&value.to_string()).expect("a bundle");
            let (runner, _) = runner(&bundle, Credentials::None, ok(""));
            let request = runner
                .plan(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .expect("plans");
            let agents: Vec<&str> = request
                .headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
                .map(|(_, value)| value.as_str())
                .collect();
            assert_eq!(agents, [sent]);
        }

        #[test]
        fn a_header_flag_goes_out_as_the_request_header_of_its_name() {
            let mut value: Value =
                serde_json::from_str(crate::test_support::BUNDLE).expect("the fixture is JSON");
            value["endpoints"][0]["command"]["headers"] =
                json!({ "x-tenant": { "kind": "string", "required": false } });
            let bundle = ApiBundle::from_json(&value.to_string()).expect("a bundle");
            let (runner, _) = runner(&bundle, Credentials::None, ok(""));
            let tenant = |flags: &Record<String>| {
                let request = runner
                    .plan(&runner.bundle().endpoints[0], flags)
                    .expect("plans");
                request
                    .headers
                    .iter()
                    .find(|(name, _)| name == "x-tenant")
                    .map(|(_, value)| value.clone())
            };
            assert_eq!(
                (
                    tenant(&values(&[("id0", "7"), ("x-tenant", "acme")])),
                    tenant(&values(&[("id0", "7")])),
                ),
                (Some("acme".to_owned()), None)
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
                        ("a".to_owned(), CliParam::new(CliParamKind::String, false)),
                        ("ok".to_owned(), CliParam::new(CliParamKind::Bool, false)),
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

        /// A file of an older Rever, or one edited by hand, calls each of these a read.
        #[rstest]
        #[case::a_change_in_a_joined_word(
            "GET",
            "/deleteuser",
            "7",
            Some("its address holds \"delete\"")
        )]
        #[case::a_change_in_an_input(
            "GET",
            "/ajax.php",
            "deleteuser",
            Some("--q holds \"delete\"")
        )]
        #[case::the_head_of_a_change(
            "HEAD",
            "/account/delete",
            "7",
            Some("its address holds \"delete\"")
        )]
        #[case::an_action_of_one_word("GET", "/ajax.php", "save", Some("--q holds \"save\""))]
        #[case::a_change_in_two_parts(
            "GET",
            "/cart/clear",
            "7",
            Some("its address holds \"clear\"")
        )]
        #[case::a_text_that_deletes(
            "GET",
            "/search",
            "delete account 7",
            Some("--q holds \"delete\"")
        )]
        #[case::a_mutation(
            "GET",
            "/graphql",
            "mutation { empty }",
            Some("--q holds \"mutation\"")
        )]
        #[case::a_text("GET", "/search", "food like mom", None)]
        #[case::a_read("GET", "/users", "7", None)]
        #[case::a_state("GET", "/orders/cancelled", "7", None)]
        #[case::a_clear_day("GET", "/weather/clear", "7", None)]
        fn what_the_file_calls_a_read_is_judged_again_with_its_values(
            #[case] method: &str,
            #[case] path: &str,
            #[case] value: &str,
            #[case] held: Option<&str>,
        ) {
            let mut bundle = bundle_with("https://a.test", vec![asked(method, path)]);
            for writes in [false, true] {
                bundle.writes = writes;
                let (runner, _) = runner(&bundle, Credentials::None, ok(""));
                let planned = runner.plan(&runner.bundle().endpoints[0], &values(&[("q", value)]));
                let refused = held.filter(|_| !writes).map(|place| {
                    format!("writes disabled for this CLI: this looks like a write, since {place}. Set \"writes\": true in the bundle to allow it.")
                });
                assert_eq!(planned.err().map(failure), refused);
            }
        }

        #[test]
        fn a_connection_that_stays_open_is_listed_and_never_called() {
            let mut bundle = fixture();
            let read = &mut bundle.endpoints[0];
            read.command.kind = CallKind::WebSocket;
            let refused = |bundle: &ApiBundle| {
                let (runner, _) = runner(bundle, Credentials::None, ok(""));
                match runner.plan(&runner.bundle().endpoints[0], &values(&[])) {
                    Err(CallError::Refused(why)) => Some(why),
                    _ => None,
                }
            };
            assert!(refused(&bundle).is_some_and(|why| why.contains("WebSocket")));
            let read = &mut bundle.endpoints[0];
            (read.command.kind, read.last_status) = (CallKind::EventStream, 0);
            assert!(refused(&bundle).is_some_and(|why| why.contains("event stream")));
            // One the capture saw end has an answer.
            bundle.endpoints[0].last_status = 200;
            assert_eq!(refused(&bundle), None);
            // So has a socket's address that a script also asked.
            let read = &mut bundle.endpoints[0].command;
            (read.kind, read.also_called) = (CallKind::WebSocket, true);
            assert_eq!(refused(&bundle), None);
            bundle.endpoints[0].command.multipart = true;
            assert!(refused(&bundle).is_some_and(|why| why.contains("multipart")));
        }

        #[test]
        fn an_endpoint_that_took_json_and_a_multipart_form_sends_the_json() {
            let mut shelf = Shelf::default();
            let mut post = |content_type: &str, body: &str, now: u64| {
                let call = CapturedCall {
                    request_id: now.to_string(),
                    method: "POST".to_owned(),
                    url: "https://a.test/items".to_owned(),
                    resource_type: Some("XHR".to_owned()),
                    status: Some(200),
                    request_headers: Some(values(&[("Content-Type", content_type)])),
                    request_post_data: Some(body.to_owned()),
                    ..CapturedCall::default()
                };
                shelf.ingest(&[call], now);
            };
            post("application/json", r#"{"title":"Hat"}"#, 1_000);
            let part = "--x\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nHat\r\n--x--";
            post("multipart/form-data; boundary=x", part, 2_000);
            let mut bundle = ApiBundle::from_site(&shelf.sites()[0], &Record::new());
            bundle.writes = true;
            assert_eq!(bundle.endpoints.len(), 1);
            assert!(bundle.endpoints[0].command.multipart);
            let (runner, _) = runner(&bundle, Credentials::None, ok(""));
            let request = runner
                .plan(&runner.bundle().endpoints[0], &values(&[("title", "Cap")]))
                .expect("plans");
            assert_eq!(request.body.as_deref(), Some(r#"{"title":"Cap"}"#));
        }

        /// `openapi.json` (its first body), `api.curl.sh` and a call of the runner.
        #[rstest]
        #[case::usual(&["application/json; charset=utf-8"], "application/json")]
        #[case::other(&["application/vnd.api+json"], "application/vnd.api+json")]
        #[case::beacon(&["text/plain;charset=UTF-8"], "text/plain")]
        #[case::several(&["application/csp-report", "application/json"], "application/json")]
        fn the_document_the_script_and_the_runner_send_the_same_content_type(
            #[case] sent: &[&str],
            #[case] expected: &str,
        ) {
            let mut shelf = Shelf::default();
            // A body without fields does not take the place of the one with flags.
            let bare = [("application/a-list", "[1]")];
            let fields = sent.iter().map(|media| (*media, r#"{"title":"Hat"}"#));
            for (now, (content_type, body)) in (1_000..).zip(bare.into_iter().chain(fields)) {
                let call = CapturedCall {
                    request_id: now.to_string(),
                    method: "POST".to_owned(),
                    url: "https://a.test/items".to_owned(),
                    resource_type: Some("XHR".to_owned()),
                    status: Some(200),
                    request_headers: Some(values(&[("Content-Type", content_type)])),
                    request_post_data: Some(body.to_owned()),
                    ..CapturedCall::default()
                };
                shelf.ingest(&[call], now);
            }
            let said = |bundle: &ApiBundle| {
                let (root, rever) = (Path::new("/nowhere"), Path::new("rever"));
                let files = Export::of_bundle(bundle.clone(), 0, root, rever, None).files;
                let document: Value = serde_json::from_str(&files.openapi_json).expect("JSON");
                let body = &document["paths"]["/items"]["post"]["requestBody"]["content"];
                let first = body.as_object().and_then(|content| content.keys().next());
                let mut script = files.api_curl_sh.lines();
                let line = script.find(|line| line.starts_with("curl "));
                let (_, header) = line
                    .and_then(|line| line.split_once("'content-type: "))
                    .expect("the header in the script");
                let (runner, _) = runner(bundle, Credentials::None, ok(""));
                let request = runner
                    .plan(&runner.bundle().endpoints[0], &values(&[("title", "Cap")]))
                    .expect("plans");
                [
                    first.expect("a body").clone(),
                    header.split('\'').next().unwrap_or_default().to_owned(),
                    request.headers.into_iter().collect::<Record<String>>()["content-type"].clone(),
                ]
            };
            let mut bundle = ApiBundle::from_site(&shelf.sites()[0], &Record::new());
            bundle.writes = true;
            assert_eq!(said(&bundle), [expected; 3]);
            // A file of an older Rever does not know what was sent.
            let mut old = serde_json::to_value(&bundle).expect("serializes");
            let command = old["endpoints"][0]["command"].as_object_mut();
            command.expect("a command").remove("bodyTypes");
            let old = ApiBundle::from_json(&old.to_string()).expect("reads");
            assert_eq!(said(&old), ["application/json"; 3]);
        }

        #[test]
        fn an_endpoint_of_unknown_effect_is_refused_like_a_write() {
            let mut bundle = fixture();
            bundle.endpoints[1].command.effect = CliEffect::Unknown;
            let (runner, _) = runner(&bundle, Credentials::None, ok(""));
            assert!(matches!(
                runner.plan(&runner.bundle().endpoints[1], &values(&[])),
                Err(CallError::WritesDisabled(_))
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
            let flags = values(&[("title", r#"{"a":[1,true]}"#), ("done", r#"[{"b":3}]"#)]);
            let body = json_body(endpoint, &flags)
                .expect("valid body")
                .expect("body");
            assert_eq!(serde_json::from_str::<Value>(&body).expect("JSON"), input);
            assert!(json_body(endpoint, &values(&[("title", "[]")])).is_err());
            assert!(json_body(endpoint, &values(&[("done", "invalid")])).is_err());
        }

        /// The bundle of a site whose page posted `bodies` to one address, one after the
        /// other.
        fn posted(bodies: &[&str]) -> ApiBundle {
            let calls: Vec<CapturedCall> = bodies
                .iter()
                .enumerate()
                .map(|(at, body)| CapturedCall {
                    request_id: at.to_string(),
                    method: "POST".to_owned(),
                    url: format!("{ORIGIN}/api/items"),
                    status: Some(200),
                    request_post_data: Some((*body).to_owned()),
                    ..CapturedCall::default()
                })
                .collect();
            let mut shelf = Shelf::default();
            for call in calls {
                shelf.ingest(&[call], 1);
            }
            let site = shelf.site(ORIGIN).expect("the site");
            let mut bundle = ApiBundle::from_site(site, &Record::new());
            bundle.writes = true;
            // As it is read from its file.
            let text = serde_json::to_string(&bundle).expect("writes");
            ApiBundle::from_json(&text).expect("reads")
        }

        fn planned(bundle: &ApiBundle, flags: &[(&str, &str)]) -> Result<Request, String> {
            let (runner, _) = runner(bundle, Credentials::None, ok(""));
            runner
                .plan(&runner.bundle().endpoints[0], &values(flags))
                .map_err(failure)
        }

        #[test]
        fn a_field_that_was_null_first_goes_out_at_the_type_of_the_value() {
            let bundle = posted(&[
                r#"{"parentId":null,"filter":null,"id":1,"note":"a"}"#,
                r#"{"parentId":12,"filter":{"tag":"a"},"id":"abc","note":"b"}"#,
            ]);
            for (flags, body) in [
                (&[("parentId", "12")][..], r#"{"parentId":12}"#),
                (&[("parentId", "null")], r#"{"parentId":null}"#),
                (&[("filter", r#"{"tag":"b"}"#)], r#"{"filter":{"tag":"b"}}"#),
                (&[("id", "7")], r#"{"id":7}"#),
                (&[("id", "abc")], r#"{"id":"abc"}"#),
                // A field with one type stays as it is.
                (&[("note", "7")], r#"{"note":"7"}"#),
            ] {
                let request = planned(&bundle, flags).expect("plans");
                assert_eq!(request.body.as_deref(), Some(body), "{flags:?}");
            }
            assert_eq!(
                planned(&bundle, &[("parentId", "abc")]),
                Err("parentId must have JSON type number or null.".to_owned())
            );
            // The bundle states the type of a field that has one.
            let stated = &bundle.endpoints[0].json_types;
            assert_eq!(stated.keys().collect::<Vec<_>>(), ["note"]);
        }

        #[test]
        fn flags_of_the_form_send_the_form_where_an_endpoint_takes_json_too() {
            let bundle = posted(&[r#"{"username":"a"}"#, "user=a&pass=b"]);
            let sent = |flags: &[(&str, &str)]| -> Result<(String, Option<String>), String> {
                let request = planned(&bundle, flags)?;
                let kind = request.headers.into_iter();
                let kind = kind.filter(|(name, _)| name == "content-type");
                Ok((
                    kind.map(|(_, value)| value).collect::<String>(),
                    request.body,
                ))
            };
            assert_eq!(
                sent(&[("user", "a"), ("pass", "b")]),
                Ok((
                    "application/x-www-form-urlencoded".to_owned(),
                    Some("user=a&pass=b".to_owned())
                ))
            );
            assert_eq!(
                sent(&[("username", "a")]),
                Ok((
                    "application/json".to_owned(),
                    Some(r#"{"username":"a"}"#.to_owned())
                ))
            );
            let refused = sent(&[("username", "a"), ("pass", "b")]).expect_err("flags of both");
            assert!(refused.contains("one call sends one body"), "{refused}");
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
            assert_eq!(
                answer,
                Answer {
                    status: 200,
                    body: r#"{"id":7}"#.to_owned(),
                    ..Answer::default()
                }
            );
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
        async fn a_body_is_masked() {
            let reply = ok(r#"{"note":"Bearer abcdefghijklmnop"}"#);
            let (runner, _) = runner(&fixture(), Credentials::None, reply);
            let answer = runner
                .call(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect("answers");
            assert_eq!(answer.body, r#"{"note":"Bearer ****"}"#);
        }

        #[tokio::test]
        async fn a_change_the_file_calls_a_read_has_an_unknown_outcome_without_an_answer() {
            let mut bundle = bundle_with("https://a.test", vec![asked("GET", "/deleteuser")]);
            bundle.writes = true;
            let nothing = Reply {
                error: Some("it took too long".to_owned()),
                ..Reply::default()
            };
            let (runner, _) = runner(&bundle, Credentials::None, nothing);
            let error = runner
                .call(&runner.bundle().endpoints[0], &values(&[]))
                .await
                .expect_err("no answer");
            assert!(matches!(error, CallError::OutcomeUnknown), "{error:?}");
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

        #[rstest]
        #[case::a_read(0, &[("id0", "7")])]
        #[case::a_write(1, &[("title", "Hat")])]
        #[tokio::test]
        async fn a_call_that_never_left_does_not_say_that_it_was_sent(
            #[case] endpoint: usize,
            #[case] flags: &[(&str, &str)],
        ) {
            let mut bundle = fixture();
            bundle.writes = true;
            let reply = Reply {
                unsent: true,
                ..failed("the host was not found")
            };
            let (runner, _) = runner(&bundle, Credentials::None, reply);
            let error = runner
                .call(&runner.bundle().endpoints[endpoint], &values(flags))
                .await
                .expect_err("no answer");
            assert!(!error.was_sent());
            assert_eq!(
                failure(error),
                "the request never reached https://api.shop.test: the host was not found"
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
            assert_eq!((answer.status, answer.body.as_str()), (status, ""));
            assert_eq!(
                answer.notes,
                [
                    "The sign-in is missing or has expired. Set REVER_API_COOKIE and REVER_API_AUTHORIZATION again or export the bundle again with your sign-in included."
                ]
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
                answer.notes,
                [
                    "The bundle was exported without a sign-in. Export it again and include your sign-in."
                ]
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
                answer.notes,
                [
                    "The sign-in in secrets.json is missing or has expired. Export the bundle again with your sign-in included."
                ]
            );
        }

        #[tokio::test]
        async fn an_env_sign_in_that_is_not_set_sends_the_call_without_one() {
            let credentials = Credentials::load(&fixture().auth, Path::new("."), ORIGIN, |_| None)
                .expect("reads");
            // The call that signs in has no sign-in yet, and a call behind none needs
            // none.
            let (runner, fake) = runner(&fixture(), credentials, ok(""));
            runner
                .call(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                .await
                .expect("the call is sent");
            let sent = fake.sent();
            assert_eq!(
                (
                    sent.len(),
                    sent[0]
                        .headers
                        .iter()
                        .any(|(name, _)| name == "cookie" || name == "authorization"),
                    runner.unset_variables(&sent[0]),
                ),
                (1, false, Vec::new())
            );
        }

        /// The export of a site whose one call sent a cookie and `header` works with the
        /// variable of the cookie alone, as an export that named nothing else did. A header
        /// that belongs to one page or one moment is not asked for.
        #[rstest]
        #[case::csrf("X-CSRF-Token", None)]
        #[case::csrf_of_asp_net("RequestVerificationToken", None)]
        #[case::captcha("X-Recaptcha-Token", None)]
        #[case::waf("X-Aws-Waf-Token", None)]
        #[case::no_sign_in("No-Auth", None)]
        #[case::session("X-Session-Id", Some("REVER_API_X_SESSION_ID"))]
        #[tokio::test]
        async fn an_export_with_a_cookie_works_with_only_the_cookie_variable_set(
            #[case] header: &str,
            #[case] unset: Option<&str>,
        ) {
            let calls = [CapturedCall {
                request_id: "1".to_owned(),
                method: "GET".to_owned(),
                url: format!("{ORIGIN}/api/cart"),
                resource_type: Some("XHR".to_owned()),
                status: Some(200),
                request_headers: Some(values(&[("Cookie", "sid=old"), (header, "old")])),
                ..CapturedCall::default()
            }];
            let mut shelf = Shelf::default();
            shelf.ingest(&calls, 1_000);
            let files = crate::folder::Export::of_bundle(
                ApiBundle::from_capture(&shelf.sites()[0], &calls),
                0,
                Path::new("/exports"),
                Path::new("rever"),
                None,
            )
            .files;
            let bundle = ApiBundle::from_json(&files.api_json).expect("reads back");
            let credentials = Credentials::load(&bundle.auth, Path::new("."), ORIGIN, |variable| {
                (variable == "REVER_API_COOKIE").then(|| "sid=abc".to_owned())
            })
            .expect("reads");
            let (runner, fake) = runner(&bundle, credentials, ok(""));
            runner
                .call(&runner.bundle().endpoints[0], &values(&[]))
                .await
                .expect("the call is sent");
            let sent = &fake.sent()[0];
            assert!(
                sent.headers
                    .contains(&("cookie".to_owned(), "sid=abc".to_owned())),
                "{:?}",
                sent.headers
            );
            let said: Vec<String> = unset
                .map(|variable| {
                    let header = header.to_ascii_lowercase();
                    format!("{variable} is not set, so the call goes without the header {header}. Every signed-in call of the capture had it.")
                })
                .into_iter()
                .collect();
            assert_eq!(runner.unset_variables(sent), said);
        }

        #[test]
        fn a_variable_that_is_not_set_is_named_with_what_the_capture_knows_of_it() {
            let said = |sent: Value| {
                let mut value: Value =
                    serde_json::from_str(crate::test_support::BUNDLE).expect("the fixture is JSON");
                value["auth"]["sent"] = sent;
                let bundle = ApiBundle::from_json(&value.to_string()).expect("a bundle");
                let credentials = Credentials::load(&bundle.auth, Path::new("."), ORIGIN, |name| {
                    (name == "REVER_API_COOKIE").then(|| "sid=abc".to_owned())
                })
                .expect("reads");
                let (runner, _) = runner(&bundle, credentials, ok(""));
                let request = runner
                    .plan(&runner.bundle().endpoints[0], &values(&[("id0", "7")]))
                    .expect("plans");
                runner.unset_variables(&request).join("\n")
            };
            const PLAIN: &str = "REVER_API_AUTHORIZATION is not set, so the call goes without the header authorization.";
            // A bundle of an older rever does not say it.
            assert_eq!(said(json!({})), PLAIN);
            assert_eq!(
                said(json!({ "authorization": "every" })),
                format!("{PLAIN} Every signed-in call of the capture had it.")
            );
            assert_eq!(
                said(json!({ "authorization": "some" })),
                format!(
                    "{PLAIN} Only some signed-in calls of the capture had it, for the others a part of the headers is enough."
                )
            );
        }

        #[test]
        fn a_sign_in_header_given_as_a_flag_goes_out_once() {
            let mut bundle = fixture();
            let flag = CliParam::new(CliParamKind::String, false);
            bundle.endpoints[0]
                .command
                .headers
                .insert("x-auth-key".to_owned(), flag);
            let credentials =
                Credentials::Headers(values(&[("x-auth-key", "from-env"), ("cookie", "sid=abc")]));
            let (runner, _) = runner(&bundle, credentials, ok(""));
            let keys = |flags: &[(&str, &str)]| -> Vec<String> {
                let planned = runner.plan(&runner.bundle().endpoints[0], &values(flags));
                let headers = planned.expect("plans").headers.into_iter();
                headers
                    .filter(|(name, _)| name == "x-auth-key")
                    .map(|(_, value)| value)
                    .collect()
            };
            assert_eq!(keys(&[("id0", "7")]), ["from-env"]);
            assert_eq!(keys(&[("id0", "7"), ("x-auth-key", "given")]), ["given"]);
        }

        #[tokio::test]
        async fn an_env_sign_in_is_read_once_at_start() {
            let credentials =
                Credentials::load(&fixture().auth, Path::new("."), ORIGIN, |variable| {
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
                Credentials::load(&file_auth("secrets.json"), &scratch.0, ORIGIN, |_| None)
                    .expect("reads");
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
        #[rstest]
        #[case::another_scheme(r#""origin": "http://api.shop.test","#)]
        #[case::another_port(r#""origin": "https://api.shop.test:8443","#)]
        #[case::another_host(r#""origin": "https://shop.test","#)]
        #[case::no_origin("")]
        fn a_sign_in_file_made_for_another_origin_is_refused(#[case] origin: &str) {
            let scratch = Scratch::new();
            scratch.file(
                "secrets.json",
                &format!(r#"{{ {origin} "headers": {{ "cookie": "session=abc" }} }}"#),
                0o600,
            );
            let error = Credentials::load(&file_auth("secrets.json"), &scratch.0, ORIGIN, |_| None)
                .expect_err("refused");
            assert!(
                error.to_string().contains("not for https://api.shop.test"),
                "{error}"
            );
        }

        #[cfg(unix)]
        #[test]
        fn a_sign_in_file_that_others_can_read_is_refused() {
            let scratch = Scratch::new();
            let path = scratch.file("secrets.json", r#"{"headers":{"cookie":"a"}}"#, 0o644);
            let error = Credentials::load(&file_auth("secrets.json"), &scratch.0, ORIGIN, |_| None)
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
        fn a_sign_in_file_that_does_not_read_is_refused_without_its_text() {
            let scratch = Scratch::new();
            for text in ["cookie=a", r#"{"headers":"sid=SECRET"}"#] {
                let path = scratch.file("secrets.json", text, 0o600);
                let auth = file_auth("secrets.json");
                let error =
                    Credentials::load(&auth, &scratch.0, ORIGIN, |_| None).expect_err("refused");
                assert_eq!(
                    error.to_string(),
                    format!(
                        "{}: not a sign-in file: line 1 does not fit",
                        path.display()
                    )
                );
            }
        }

        #[test]
        fn a_sign_in_file_that_is_not_there_says_so() {
            let scratch = Scratch::new();
            let error = Credentials::load(&file_auth("secrets.json"), &scratch.0, ORIGIN, |_| None)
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
