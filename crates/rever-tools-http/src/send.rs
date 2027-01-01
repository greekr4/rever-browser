//! The single send path every probe funnels through, so the capture-not-send
//! safety net lives in one place. Mirrors the engine's `intercept::on_load`
//! fence rule: out-of-scope URLs are refused, and while the fence is active a
//! state-changing request is recorded instead of sent.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rever_core::secret_scan::{is_sensitive_header, is_sign_in_key};
use rever_scope::fence::{fence_reason, is_fence_active, record_fence_block};
use rever_scope::ip_guard;
use rever_scope::own_send::{Admitted, Outgoing, admit};
use rever_scope::scope::{same_site, scope_block_for_url, site_block};
use rever_tools_api::caller::is_scans;

use crate::request_spec::RequestSpec;

thread_local! {
    /// Requests this thread has put on the wire through [`send`] and the raw
    /// socket. A probe runs on one thread, so a caller that reads it before and
    /// after a probe knows how many requests that probe made.
    static SENT: Cell<u64> = const { Cell::new(0) };
    /// See [`unanswered_on_this_thread`].
    static UNANSWERED: Cell<u64> = const { Cell::new(0) };

    /// Why a gate held a request of this thread ([`take_held`]).
    static HELD: RefCell<Option<String>> = const { RefCell::new(None) };

    /// Once it is set this thread sends nothing more ([`stop_on`]).
    static STOP: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

/// Why a request did not go out whose thread was told to stop ([`stop_on`]).
pub const STOPPED: &str = "the scan was stopped before this request";

/// Lets this thread send nothing more once `stop` is set: a check in the middle of its
/// requests ends without the rest. It holds for as long as the thread lives.
pub fn stop_on(stop: Arc<AtomicBool>) {
    STOP.set(Some(stop));
}

/// [`STOPPED`] once this thread was told to stop, or the running call is of a session whose
/// scan was. The two transports ask before all else.
pub(crate) fn not_stopped() -> Result<(), String> {
    let stopped = STOP.with_borrow(|stop| {
        stop.as_ref()
            .is_some_and(|stop| stop.load(Ordering::Relaxed))
    });
    if stopped || rever_tools_api::caller::is_stopped() {
        return Err(STOPPED.to_owned());
    }
    Ok(())
}

/// What `work` gives, or `None` once its scan is stopped: a tool that has a page ask the site
/// many times ends then, also while the page does not answer.
pub async fn unless_stopped<T>(work: impl Future<Output = T>) -> Option<T> {
    let stopped = async {
        while not_stopped().is_ok() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    tokio::select! {
        biased;
        () = stopped => None,
        answer = work => Some(answer),
    }
}

/// Requests this thread has sent through [`send`] and [`send_raw_over_socket`].
pub fn sent_on_this_thread() -> u64 {
    SENT.with(Cell::get)
}

/// Requests of this thread that no server had an answer for: refused by the scope or the
/// fence, not connected, closed or broken off without a whole reply, or turned away because
/// the server had no time (429, 502 to 504). A probe that has one of these cannot say that
/// something is not there, and most of them do not tell in their result.
pub fn unanswered_on_this_thread() -> u64 {
    UNANSWERED.with(Cell::get)
}

/// Counts one request as it leaves. Only the two transports call this.
pub(crate) fn count_send() {
    SENT.with(|sent| sent.set(sent.get() + 1));
}

/// Counts what came back for one request: its status, 0 for none, whether it is whole, and
/// the usual case when there is one.
pub(crate) fn count_answer(status: u16, whole: bool, case: Option<NoAnswer>) {
    let silent = !whole || is_silent(status);
    if silent {
        UNANSWERED.with(|unanswered| unanswered.set(unanswered.get() + 1));
    }
    let why = match case {
        _ if is_busy(status) => 4,
        Some(NoAnswer::NoHost) => 0,
        Some(NoAnswer::Refused) => 1,
        Some(NoAnswer::TimedOut) => 2,
        Some(NoAnswer::Certificate) | None => 3,
        Some(NoAnswer::Redirects) => 5,
    };
    note_answer(silent.then_some(SILENCE[why]), whole && status == 403);
}

/// Counts for [`with_answers`] a request that a page sent for the work, with the status the
/// page got: none when its `fetch` failed, and 0 for a redirect that it did not follow.
pub fn count_answer_of_page(status: Option<u16>) {
    let silence = match status {
        None => Some(SILENCE[3]),
        Some(status) => is_busy(status).then_some(SILENCE[4]),
    };
    // A firewall can let the page in and not this program.
    note_answer(silence, false);
}

/// Whether the server had no time for the request.
fn is_busy(status: u16) -> bool {
    matches!(status, 429 | 502..=504)
}

/// Whether `status` is no answer to what was asked: none came, or the server had no time.
fn is_silent(status: u16) -> bool {
    status == 0 || is_busy(status)
}

/// Outside of [`with_answers`] nobody asks.
fn note_answer(silence: Option<&'static str>, refused: bool) {
    let _ = ANSWERS.try_with(|answers| {
        let (answers, stayed) = &mut *answers.borrow_mut();
        if std::mem::take(stayed) {
            return;
        }
        answers.asked += 1;
        answers.refused += usize::from(refused);
        let Some(why) = silence else { return };
        answers.silent += 1;
        if !answers.reasons.contains(&why) {
            answers.reasons.push(why);
        }
    });
}

/// Why a request had no answer, as [`Answers::reasons`] says it.
pub const SILENCE: [&str; 7] = [
    "host not found",
    "connection refused",
    "no answer in time",
    "connection failed",
    "HTTP 429 or 502 to 504",
    "too many redirects",
    "HTTP 403 to everything, maybe from a firewall or for an ended login",
];

tokio::task_local! {
    /// And whether the request that is counted next did not leave.
    static ANSWERS: RefCell<(Answers, bool)>;
}

/// What came back for the requests of one piece of work. One that did not leave, since a gate
/// held it or nobody could write it down, is in neither count.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Answers {
    pub asked: usize,
    /// See [`unanswered_on_this_thread`].
    pub silent: usize,
    /// Answered with a 403. Whether a firewall says so to everybody is for the check to find out.
    pub refused: usize,
    /// Of [`SILENCE`], each once.
    pub reasons: Vec<&'static str>,
}

/// Runs `work` and tells what came back for its requests. The server for agents moves a task
/// from thread to thread, so the counters of a thread cannot tell there.
pub async fn with_answers<T>(work: impl Future<Output = T>) -> (T, Answers) {
    let counted = async {
        let done = work.await;
        (done, ANSWERS.with(RefCell::take).0)
    };
    ANSWERS.scope(RefCell::default(), counted).await
}

/// The request that is counted next did not leave.
fn note_stayed() {
    let _ = ANSWERS.try_with(|answers| answers.borrow_mut().1 = true);
}

/// Returned body is capped so a huge response can't blow up probe memory; the
/// probes only read status, headers, and a bounded slice of the body.
const MAX_BODY_BYTES: usize = 512 * 1024;

/// Why the last request of this thread did not go out that the scope, the fence or the rule
/// of a proven site held, since this was last asked. A probe often drops the error of one
/// send among many, and its answer then reads as if it had looked.
pub fn take_held() -> Option<String> {
    HELD.take()
}

/// Keeps `reason` for [`take_held`]. The two transports call this for what they hold.
pub(crate) fn note_held(reason: &str) {
    note_stayed();
    HELD.set(Some(reason.to_owned()));
}

/// The outcome of one send. A request that never went out (scope refusal, fence
/// block, transport error) has `status` 0 (or 204 for a fence block) and says
/// why in `error`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendOutcome {
    pub status: u16,
    /// Lowercased header names → values, as the TypeScript keyed them.
    pub headers: Vec<(String, String)>,
    /// The address that answered, after the redirects that were followed.
    pub url: String,
    pub body: String,
    /// The body goes on after what `body` has of it.
    pub cut: bool,
    /// The body is not UTF-8 text, and U+FFFD stands in `body` for the bytes that are not.
    pub lossy: bool,
    pub elapsed_ms: u64,
    pub error: Option<String>,
    /// The usual case behind `error`, whose text does not name it.
    pub no_answer: Option<NoAnswer>,
    /// The request reached no server: a gate held it, or no connection came about.
    pub unsent: bool,
}

/// The usual cases in which a request gets no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoAnswer {
    NoHost,
    Refused,
    TimedOut,
    Certificate,
    /// Each redirect led to the next one.
    Redirects,
}

impl NoAnswer {
    fn of(error: &reqwest::Error) -> Option<Self> {
        use std::error::Error;
        if error.is_timeout() {
            return Some(Self::TimedOut);
        }
        if error.is_redirect() {
            return Some(Self::Redirects);
        }
        // The types of the name lookup and of TLS are private to the client: their texts tell.
        std::iter::successors(error.source(), |&cause| cause.source()).find_map(|cause| {
            let refused = |io: &std::io::Error| io.kind() == std::io::ErrorKind::ConnectionRefused;
            let text = cause.to_string();
            if cause.downcast_ref().is_some_and(refused) {
                Some(Self::Refused)
            } else if text.starts_with("dns error") {
                Some(Self::NoHost)
            } else {
                text.starts_with("invalid peer certificate")
                    .then_some(Self::Certificate)
            }
        })
    }
}

/// The start of the error of a reply whose body broke off after its status came.
const BODY_BROKE_OFF: &str = "sent, but the response body could not be read";

impl SendOutcome {
    /// The server answered with a status, even if the body broke off later. A refused,
    /// held (the fence's 204) or failed send did not.
    pub fn answered(&self) -> bool {
        self.status != 0
            && self
                .error
                .as_deref()
                .is_none_or(|error| error.starts_with(BODY_BROKE_OFF))
    }

    /// Whether this is no answer that a check can compare another one with: none came, its body
    /// broke off, or the server had no time.
    pub fn silent(&self) -> bool {
        self.error.is_some() || is_silent(self.status)
    }

    /// A request that a gate held. The thread keeps the reason ([`take_held`]).
    fn held(status: u16, reason: String) -> Self {
        note_held(&reason);
        SendOutcome {
            status,
            ..Self::refused(reason)
        }
    }

    fn refused(error: String) -> Self {
        note_stayed();
        SendOutcome {
            error: Some(error),
            unsent: true,
            ..SendOutcome::default()
        }
    }

    /// Where the answer sends its reader, when it is a redirect that was not followed.
    /// A browser goes there and shows nothing of the answer.
    pub fn redirect(&self) -> Option<&str> {
        let location = self.header("location");
        location.filter(|_| (300..400).contains(&self.status))
    }

    /// Case-insensitive header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(n, _)| *n == lower)
            .map(|(_, v)| v.as_str())
    }
}

/// Send one spec. Out of scope → refused; fence active and the request mutates
/// state → recorded and returned as 204, not sent. Every probe must go through
/// here so none can open its own socket and leak past the safety net.
///
/// A redirect is followed on the site of `spec.url` only ([`same_site`]), with a scope or
/// without one. Any other comes back as its 3xx answer ([`SendOutcome::redirect`]): the
/// host it names is not the one under test, and a 307 would repeat the payload there.
pub async fn send(spec: &RequestSpec, timeout: Duration) -> SendOutcome {
    send_gated(spec, timeout, false, Redirects::SameSite).await
}

/// [`send`] for a check that says it never writes to a host of somebody else: the fence holds
/// such a request also while nothing else has it up, for an agent that asks outside of a scan.
pub async fn send_fenced(spec: &RequestSpec, timeout: Duration) -> SendOutcome {
    let outcome = send_if_allowed(spec, timeout, false, Redirects::SameSite, true).await;
    count_answer(outcome.status, outcome.error.is_none(), outcome.no_answer);
    outcome
}

/// [`send`] that follows no redirect: the answer to a form is the 3xx itself.
pub async fn send_once(spec: &RequestSpec, timeout: Duration) -> SendOutcome {
    send_gated(spec, timeout, false, Redirects::None).await
}

/// [`send`] beside the work of a check, which follows a redirect only on the same origin and to
/// an address that `passes`. When a gate holds it, that is no reason to say that the check did
/// not look: [`take_held`] tells what it told before, or that all stopped.
pub async fn send_aside(
    spec: &RequestSpec,
    timeout: Duration,
    passes: impl Fn(&str) -> bool + Send + Sync + 'static,
) -> SendOutcome {
    let before = take_held();
    let outcome = send_gated(spec, timeout, false, Redirects::Passing(Box::new(passes))).await;
    HELD.set(take_held().filter(|why| why == STOPPED).or(before));
    outcome
}

/// [`send`] for a request a person sends by hand to any site: the same scope and
/// fence gates without the rules of the Scope editor, which are for agents, and the server
/// certificate is checked. A self-signed host fails with a TLS error. It follows a redirect
/// to any site, but for a request with a login in a header that the client would take along
/// (`X-Api-Key`).
pub async fn send_verified(spec: &RequestSpec, timeout: Duration) -> SendOutcome {
    // The client leaves these out for another host itself.
    let left_out = |name: &str| {
        ["authorization", "cookie", "proxy-authorization"]
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known))
    };
    let goes_along = spec
        .headers
        .keys()
        .any(|name| (is_sensitive_header(name) || is_sign_in_key(name)) && !left_out(name));
    let redirects = if goes_along {
        Redirects::SameSite
    } else {
        Redirects::Any
    };
    send_gated(spec, timeout, true, redirects).await
}

/// [`send_verified`] that follows a redirect only to the scheme, host and port of
/// `spec.url`. A redirect anywhere else comes back as its 3xx answer, so neither
/// the body nor a header of the request goes there.
pub async fn send_verified_same_origin(spec: &RequestSpec, timeout: Duration) -> SendOutcome {
    send_gated(spec, timeout, true, Redirects::SameOrigin).await
}

/// [`send_verified_same_origin`] for the call that signs in. It follows only a redirect that
/// repeats the call (307, 308). The answer to a form is often a 302 or a 303 to a page, and
/// it is the one with the cookies: a client that goes on to the page shows none of them.
pub async fn send_verified_sign_in(spec: &RequestSpec, timeout: Duration) -> SendOutcome {
    send_gated(spec, timeout, true, Redirects::Repeated).await
}

/// [`send_verified_same_origin`] that follows a redirect only to an address that `passes`.
pub async fn send_verified_passing(
    spec: &RequestSpec,
    timeout: Duration,
    passes: impl Fn(&str) -> bool + Send + Sync + 'static,
) -> SendOutcome {
    send_gated(spec, timeout, true, Redirects::Passing(Box::new(passes))).await
}

/// How long a connection may take to come about, TLS included. A host that drops packets
/// would take the whole time of the request, and then nobody knows whether it was sent.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The most redirects one send follows.
const MAX_REDIRECTS: usize = 20;

/// Whether a request to the first address may be redirected to the second one.
type Stays = Box<dyn Fn(&reqwest::Url, &reqwest::Url) -> bool + Send + Sync>;

/// Which redirects a send follows.
enum Redirects {
    None,
    /// Up to [`MAX_REDIRECTS`], to any host.
    Any,
    /// Up to [`MAX_REDIRECTS`], to the origin of the first URL only.
    SameOrigin,
    /// [`Redirects::SameOrigin`], and only those that send the same request again.
    Repeated,
    /// [`Redirects::SameOrigin`], and only to an address that passes this.
    Passing(Box<dyn Fn(&str) -> bool + Send + Sync>),
    /// Up to [`MAX_REDIRECTS`], on the site of the first URL only.
    SameSite,
}

impl Redirects {
    /// `admitted` judges each one on the site as it did the request.
    fn policy(self, admitted: Admitted) -> reqwest::redirect::Policy {
        let repeated = matches!(self, Self::Repeated);
        let same_origin =
            |first: &reqwest::Url, next: &reqwest::Url| first.origin() == next.origin();
        let stays: Stays = match self {
            Self::None => return reqwest::redirect::Policy::none(),
            Self::Any => {
                return reqwest::redirect::Policy::custom(|attempt| {
                    if ip_guard::refusal("REDIRECT", attempt.url().as_str()).is_some() {
                        attempt.stop()
                    } else {
                        reqwest::redirect::Policy::limited(MAX_REDIRECTS).redirect(attempt)
                    }
                });
            }
            Self::SameOrigin | Self::Repeated => Box::new(same_origin),
            Self::Passing(passes) => {
                Box::new(move |first, next| same_origin(first, next) && passes(next.as_str()))
            }
            Self::SameSite => Box::new(|first, next| same_site(first.as_str(), next.as_str())),
        };
        reqwest::redirect::Policy::custom(move |attempt| {
            let (first, next) = (attempt.previous().first(), attempt.url());
            let status = attempt.status().as_u16();
            let another = repeated && !matches!(status, 307 | 308);
            if another {
                attempt.stop()
            } else if attempt.previous().len() >= MAX_REDIRECTS {
                attempt.error("too many redirects")
            } else if first.is_some_and(|first| stays(first, next))
                && admitted.follows(status, next.as_str())
            {
                attempt.follow()
            } else {
                attempt.stop()
            }
        })
    }
}

async fn send_gated(
    spec: &RequestSpec,
    timeout: Duration,
    verify_tls: bool,
    redirects: Redirects,
) -> SendOutcome {
    let outcome = send_if_allowed(spec, timeout, verify_tls, redirects, is_fence_active()).await;
    count_answer(outcome.status, outcome.error.is_none(), outcome.no_answer);
    outcome
}

async fn send_if_allowed(
    spec: &RequestSpec,
    timeout: Duration,
    verify_tls: bool,
    redirects: Redirects,
    fenced: bool,
) -> SendOutcome {
    crate::site_wait::wait().await;
    if let Err(stopped) = not_stopped() {
        return SendOutcome::held(0, stopped);
    }
    let blocked = if verify_tls {
        site_block(&spec.url)
    } else {
        scope_block_for_url(Some(&spec.url))
    };
    if let Some(block) = blocked {
        return SendOutcome::held(0, block);
    }
    if fenced && let Some(reason) = fence_reason(&spec.method, &spec.url) {
        record_fence_block(&spec.method, &spec.url, reason);
        return SendOutcome::held(
            204,
            format!(
                "fence active: {reason:?} request recorded, not sent (capture-not-send). Mark the host a lab target to let it through."
            ),
        );
    }
    // IP-level backstop, mirroring the page-load path in rever's intercept:
    // a scoped host that resolves only to forbidden addresses (DNS rebinding
    // into internal ranges or cloud metadata) must not be sent to either.
    // Loopback and lab hosts are exempt by name in fence_reason already.
    if let Some(refusal) = ip_guard::refusal(&spec.method, &spec.url) {
        return SendOutcome::held(204, refusal);
    }
    // What a person sends by hand is theirs, and so is what they ask an agent for.
    let admitted = if verify_tls {
        Ok(Admitted::by_hand())
    } else if !is_scans() {
        Ok(Admitted::default())
    } else {
        let body = spec.body.as_deref();
        admit(Outgoing::new(&spec.method, &spec.url, &spec.headers, body))
    };
    let admitted = match admitted {
        Ok(admitted) => admitted,
        Err(refusal) => return SendOutcome::held(0, refusal),
    };
    let policy = redirects.policy(admitted.clone());
    let outcome = send_unfenced(spec, timeout, verify_tls, policy).await;
    admitted.answered(outcome.status);
    crate::site_wait::heard(&outcome);
    outcome
}

/// The transport, with no scope/fence check — keep this private so the gate
/// above is the only entry point.
async fn send_unfenced(
    spec: &RequestSpec,
    timeout: Duration,
    verify_tls: bool,
    redirects: reqwest::redirect::Policy,
) -> SendOutcome {
    let started = Instant::now();
    let method = match reqwest::Method::from_bytes(spec.method.as_bytes()) {
        Ok(method) => method,
        Err(_) => return SendOutcome::refused(format!("invalid method: {}", spec.method)),
    };

    let mut header_map = reqwest::header::HeaderMap::new();
    for (name, value) in spec.sent_headers() {
        // Skip a header reqwest can't represent rather than failing the whole
        // send — a probe tolerates a dropped header, not a dead request.
        if let (Ok(name), Ok(value)) = (
            reqwest::header::HeaderName::from_bytes(name.as_bytes()),
            reqwest::header::HeaderValue::from_str(value),
        ) {
            header_map.insert(name, value);
        }
    }

    // A client per send on purpose: a probe runs on a runtime of its own, and a
    // connection pooled across probes would outlive the runtime that drives it
    // (its next send then ends with an incomplete message).
    // A probe's targets are scoped / owned (loopback, lab, or an authorized host),
    // where self-signed certs are the norm — same rationale as raw_http's
    // AcceptAnyCert. A hand-sent request goes to any site, so it verifies.
    // A redirect is the answer of a server that has the request.
    let moved = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&moved);
    let redirects = reqwest::redirect::Policy::custom(move |attempt| {
        seen.store(true, Ordering::Relaxed);
        redirects.redirect(attempt)
    });
    let client = match reqwest::Client::builder()
        .danger_accept_invalid_certs(!verify_tls)
        .redirect(redirects)
        .timeout(timeout)
        .connect_timeout(timeout.min(CONNECT_TIMEOUT))
        .build()
    {
        Ok(client) => client,
        Err(error) => return SendOutcome::refused(error.to_string()),
    };

    let mut request = client.request(method, &spec.url).headers(header_map);
    if let Some(body) = spec.body_bytes() {
        request = request.body(body.to_vec());
    }

    count_send();
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            return SendOutcome {
                elapsed_ms: elapsed_ms(started),
                error: Some(error.to_string()),
                no_answer: NoAnswer::of(&error),
                unsent: error.is_connect() && !moved.load(Ordering::Relaxed),
                ..SendOutcome::default()
            };
        }
    };

    let status = response.status().as_u16();
    let url = response.url().to_string();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| {
            // Latin-1, as fetch keys header bytes.
            let value: String = value.as_bytes().iter().map(|&b| char::from(b)).collect();
            (name.as_str().to_ascii_lowercase(), value)
        })
        .collect();
    let endless = response.headers().get(reqwest::header::CONTENT_TYPE);
    let endless = endless.is_some_and(|kind| kind.as_bytes().starts_with(EVENTS.as_bytes()));
    if endless {
        let (start, ended) = start_of(response).await;
        let (body, lossy) = text_of(&start, !ended);
        return SendOutcome {
            status,
            headers,
            url,
            body,
            cut: !ended,
            lossy,
            elapsed_ms: elapsed_ms(started),
            ..SendOutcome::default()
        };
    }
    // The request left: a body that breaks off keeps its status but says why.
    let (body, lossy, cut, error, no_answer) = match response.bytes().await {
        Ok(bytes) => {
            let slice = &bytes[..bytes.len().min(MAX_BODY_BYTES)];
            let cut = slice.len() < bytes.len();
            let (body, lossy) = text_of(slice, cut);
            (body, lossy, cut, None, None)
        }
        Err(error) => {
            let why = format!("{BODY_BROKE_OFF}: {error}");
            (String::new(), false, false, Some(why), NoAnswer::of(&error))
        }
    };

    SendOutcome {
        status,
        headers,
        url,
        body,
        cut,
        lossy,
        elapsed_ms: elapsed_ms(started),
        error,
        no_answer,
        ..SendOutcome::default()
    }
}

/// `bytes` as text, and whether some of them were none and got replaced. Half a character
/// at the end of a body that was `cut` is left out.
fn text_of(bytes: &[u8], cut: bool) -> (String, bool) {
    let whole = match std::str::from_utf8(bytes) {
        Err(error) if cut && error.error_len().is_none() => &bytes[..error.valid_up_to()],
        _ => bytes,
    };
    let text = String::from_utf8_lossy(whole);
    let lossy = matches!(text, Cow::Owned(_));
    (text.into_owned(), lossy)
}

/// The kind of an answer that goes on for as long as somebody listens.
pub const EVENTS: &str = "text/event-stream";
/// How long it is listened to.
const LISTEN: Duration = Duration::from_secs(2);

/// What an answer that can go on for ever sent in the first two seconds, and whether that
/// was all of it.
async fn start_of(mut response: reqwest::Response) -> (Vec<u8>, bool) {
    let mut start = Vec::new();
    let end = tokio::time::Instant::now() + LISTEN;
    while start.len() < MAX_BODY_BYTES {
        match tokio::time::timeout_at(end, response.chunk()).await {
            Ok(Ok(Some(piece))) => start.extend_from_slice(&piece),
            Ok(Ok(None)) => return (start, true),
            _ => break,
        }
    }
    (start, false)
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::request_spec::RequestSpec;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    fn spec(url: &str, method: &str) -> RequestSpec {
        RequestSpec {
            url: url.to_owned(),
            method: method.to_owned(),
            ..RequestSpec::default()
        }
    }

    /// Scope and fence are process-wide; cargo runs tests in parallel, so the
    /// ones touching that global state run one at a time and start clean.
    pub(crate) fn serial() -> MutexGuard<'static, ()> {
        static SERIAL: Mutex<()> = Mutex::new(());
        let guard = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        rever_scope::scope::clear_scope();
        while rever_scope::fence::is_fence_active() {
            rever_scope::fence::release_fence();
        }
        rever_scope::fence::set_own_site_scan(None);
        rever_scope::fence::clear_owned_hosts();
        guard
    }

    /// An event stream goes on until somebody closes it. A check reads its start.
    #[test]
    fn an_answer_that_never_ends_is_read_for_a_moment() {
        use std::io::{Read, Write};
        let _serial = serial();
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut socket, _) = server.accept().unwrap();
            let _ = socket.read(&mut [0; 2048]);
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n\r\n";
            let _ = socket.write_all(head.as_bytes());
            while socket.write_all(b"data: tick\n\n").is_ok() {
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let page = spec(&format!("http://127.0.0.1:{port}/news"), "GET");
        let out = runtime.block_on(send(&page, Duration::from_secs(20)));
        assert_eq!((out.status, &out.error), (200, &None));
        assert!(out.cut && out.body.starts_with("data: tick"), "{out:?}");
        assert!(out.elapsed_ms < 10_000, "{}", out.elapsed_ms);
    }

    #[test]
    fn a_thread_that_was_told_to_stop_sends_nothing_more() {
        use rever_scope::scope_rules::{ScopeRules, clear_rules, set_rules};
        let _serial = serial();
        // A thread of its own: the stop holds for as long as it lives.
        let stopped = std::thread::spawn(|| {
            let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            server.set_nonblocking(true).unwrap();
            let port = server.local_addr().unwrap().port();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let second = Duration::from_secs(1);
            let stop = Arc::new(AtomicBool::new(false));
            stop_on(stop.clone());
            assert_eq!(not_stopped(), Ok(()));
            stop.store(true, Ordering::Relaxed);
            let page = spec(&format!("http://127.0.0.1:{port}/"), "GET");
            let sent = runtime.block_on(send(&page, second));
            let why = [sent.error, take_held()];
            let payload = b"GET / HTTP/1.1\r\n\r\n";
            let raw =
                crate::raw_http::send_raw_over_socket("127.0.0.1", port, payload, false, second);
            assert!(server.accept().is_err(), "a request came");
            let held = take_held();
            // A plain call beside the work leaves what the work was told, and tells of the stop.
            set_rules(ScopeRules {
                include: Vec::new(),
                exclude: vec![format!("localhost:{port}/kept*")],
            });
            stop.store(false, Ordering::Relaxed);
            let kept = spec(&format!("http://127.0.0.1:{port}/kept"), "GET");
            for before in [None, Some("the fence".to_owned())] {
                HELD.set(before.clone());
                let out = runtime.block_on(send_aside(&kept, second, |_| true));
                assert!(out.error.unwrap().contains("Scope editor"));
                assert_eq!(take_held(), before);
            }
            clear_rules();
            stop.store(true, Ordering::Relaxed);
            runtime.block_on(send_aside(&page, second, |_| true));
            assert_eq!(take_held().as_deref(), Some(STOPPED));
            (why, [raw.err(), held], sent_on_this_thread())
        });
        let why = || [Some(STOPPED.to_owned()), Some(STOPPED.to_owned())];
        assert_eq!(stopped.join().unwrap(), (why(), why(), 0));
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn no_sender_carries_a_write_a_red_team_scan_may_not_send() {
        use crate::{grpc_call::GrpcCall, raw_http::RawHttp, repeater::RepeaterSend};
        use rever_scope::fence::{OwnSiteScan, judge_tools, set_own_site_scan, tool_writes};
        use rever_scope::own_send::NOT_SENT;
        use rever_tools_api::tool::{Tool, ToolContext};
        use serde_json::json;

        let _serial = serial();
        let host = "own-site.invalid";
        rever_scope::fence::set_owned_hosts(&[host]);
        let ctx = ToolContext::for_tests();
        let second = Duration::from_secs(1);
        let post = |path: &str| spec(&format!("https://{host}{path}"), "POST");
        let before = sent_on_this_thread();
        for rule in [
            OwnSiteScan::Held,
            OwnSiteScan::Forms(format!("https://{host}/")),
        ] {
            set_own_site_scan(Some(rule));
            judge_tools();
            let order = json!({ "url": post("/orders").url, "method": "POST" });
            let raw = json!({ "host": host, "port": 443, "tls": true, "method": "POST", "path": "/orders" });
            let grpc = json!({ "target": format!("{host}:443"), "path": "/shop.Orders/Place", "fields": [], "tls": true });
            let calls: [(&dyn Tool, _); 3] = [
                (&RepeaterSend, json!({ "modifications": order })),
                (&RawHttp, raw),
                (&GrpcCall, grpc),
            ];
            for (tool, args) in calls {
                let answer = serde_json::to_string(&tool.call(&ctx, args).await).unwrap();
                assert!(answer.contains(NOT_SENT), "{}: {answer}", tool.def().name);
            }
            // A method that reads goes also without a yes, and it is no write.
            let get = json!({ "target": format!("{host}:443"), "path": "/shop.Orders/GetOrder", "fields": [], "tls": true });
            let answer = format!("{:?}", GrpcCall.call(&ctx, get).await);
            assert!(!answer.contains(NOT_SENT), "{answer}");
            // The checks send this way.
            take_held();
            let out = send(&post("/orders"), second).await;
            assert!(!out.answered() && out.error.as_ref().unwrap().starts_with(NOT_SENT));
            assert_eq!(take_held(), out.error);
        }
        assert_eq!((sent_on_this_thread(), tool_writes().0.len()), (before, 0));

        // The yes lets a write go that the list allows, and the report has it.
        let sent = send(&post("/notes"), second).await;
        assert!(!sent.error.unwrap().contains(NOT_SENT));
        assert_eq!(sent_on_this_thread(), before + 1);
        assert_eq!(tool_writes().0[0].write.url, post("/notes").url);

        // What the user sends by hand is not the scan's, and neither is what they ask
        // another agent for: that of the app's chat or an outside one.
        use rever_tools_api::caller::{AgentId, add_scan_session, as_external, as_own_agent};
        let order = post("/orders");
        let by_hand = send_verified(&order, second).await;
        let chat = AgentId::own("pid:900012:7");
        let asked = async || {
            let raw = json!({ "host": host, "port": 443, "tls": true, "method": "POST", "path": "/orders" });
            let grpc = json!({ "target": format!("{host}:443"), "path": "/shop.Orders/Place", "fields": [], "tls": true });
            let args = json!({ "modifications": { "url": order.url, "method": "POST" } });
            [
                format!("{:?}", send(&order, second).await),
                format!("{:?}", RawHttp.call(&ctx, raw).await),
                format!("{:?}", GrpcCall.call(&ctx, grpc).await),
                format!("{:?}", RepeaterSend.call(&ctx, args).await),
            ]
        };
        let chats = as_own_agent(chat, asked()).await;
        let outside = as_external(asked()).await;
        add_scan_session(900_011, Some(7));
        let session = as_own_agent(AgentId::own("pid:900011:7"), asked()).await;
        assert!(!by_hand.error.unwrap().contains(NOT_SENT));
        for (answers, held) in [(chats, false), (outside, false), (session, true)] {
            for answer in answers {
                assert_eq!(answer.contains(NOT_SENT), held, "{answer}");
            }
        }
        assert_eq!(tool_writes().0.len(), 1);
        set_own_site_scan(None);
        rever_scope::fence::clear_owned_hosts();
    }

    /// A check that a session of the scan asked for ends with the scan, and one that the user or
    /// their own agent asked for goes on.
    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_session_of_a_stopped_scan_sends_nothing_more() {
        use rever_tools_api::caller::{
            AgentId, add_scan_session, as_external, as_own_agent, set_scan_stop,
        };

        let _serial = serial();
        let (port, asked) = site(|_, _| "200 OK".to_owned());
        let page = spec(&format!("http://127.0.0.1:{port}/"), "GET");
        add_scan_session(900_031, Some(7));
        let second = Duration::from_secs(1);
        let session = || as_own_agent(AgentId::own("pid:900031:7"), send(&page, second));
        let stop = Arc::new(AtomicBool::new(false));
        set_scan_stop(stop.clone());
        assert_eq!(session().await.status, 200);
        stop.store(true, Ordering::Relaxed);
        let (refused, others) = (
            session().await,
            [
                send(&page, second).await.status,
                as_external(send(&page, second)).await.status,
            ],
        );
        set_scan_stop(Arc::default());
        assert_eq!(refused.error.as_deref(), Some(STOPPED));
        assert_eq!(others, [200, 200]);
        assert_eq!(asked.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn refuses_out_of_scope_url_without_sending() {
        let _serial = serial();
        rever_scope::scope::set_scope(&["allowed.test"]);
        let out = send(&spec("https://evil.test/x", "GET"), Duration::from_secs(1)).await;
        assert_eq!(out.status, 0);
        assert!(out.error.as_deref().unwrap_or("").contains("Out of scope"));
        assert!(!out.answered());
        rever_scope::scope::clear_scope();
    }

    /// The hosts of `scope_set` hold for a sender that opens a socket itself as they do for
    /// the others.
    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_raw_request_and_a_grpc_call_stay_on_the_hosts_that_were_set() {
        let _serial = serial();
        let (port, asked) = site(|_, _| "200 OK".to_owned());
        let context = rever_tools_api::tool::ToolContext::for_tests();
        let mut went = Vec::new();
        for scope in ["allowed.test", &format!("http://localhost:{port}/")] {
            rever_scope::scope::set_scope(&[scope]);
            let raw = serde_json::json!({ "host": "127.0.0.1", "port": port, "path": "/raw" });
            let raw = rever_tools_api::tool::Tool::call(&crate::raw_http::RawHttp, &context, raw);
            let raw = raw.await;
            let grpc = serde_json::json!({
                "target": format!("127.0.0.1:{port}"), "path": "/a.B/Get", "fields": [], "timeoutMs": 200,
            });
            let grpc =
                rever_tools_api::tool::Tool::call(&crate::grpc_call::GrpcCall, &context, grpc);
            let grpc = grpc.await;
            let refused = |answer: &rever_tools_api::utils::ToolResult| {
                format!("{:?}", answer.content)
                    .contains("not within the allowed scope [allowed.test]")
            };
            went.push([refused(&raw), refused(&grpc)]);
        }
        rever_scope::scope::clear_scope();
        assert_eq!(went, [[true, true], [false, false]]);
        // The server speaks no HTTP/2, so of the gRPC call it saw the connection at most.
        let asked = asked.lock().unwrap();
        let lines = asked.iter().filter(|text| text.starts_with("GET /raw "));
        assert_eq!(lines.count(), 1);
    }

    /// Whatever way a request takes, a rule of the Scope editor holds for it. Only what the
    /// user sends by hand goes out.
    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn every_sender_keeps_to_the_rules_of_the_user_and_the_user_does_not() {
        use rever_scope::scope_rules::{ScopeRules, clear_rules, set_rules};
        let _serial = serial();
        let (port, asked) = site(|_, path| match path {
            "/moved" => "302 Found\r\nLocation: /kept/x".to_owned(),
            _ => "200 OK".to_owned(),
        });
        set_rules(ScopeRules {
            include: Vec::new(),
            exclude: vec![format!("localhost:{port}/kept*")],
        });
        let second = Duration::from_secs(2);
        let url = |path: &str| format!("http://127.0.0.1:{port}{path}");
        let kept = send(&spec(&url("/kept"), "GET"), second).await;
        let moved = send(&spec(&url("/moved"), "GET"), second).await;
        let raw = |line: &str| {
            let bytes = format!("{line}\r\nHost: a\r\n\r\n");
            crate::raw_http::send_raw_over_socket(
                "127.0.0.1",
                port,
                bytes.as_bytes(),
                false,
                second,
            )
        };
        let raws = [
            raw("GET /kept/1 HTTP/1.1"),
            raw("GET /%6bept HTTP/1.1"),
            // A second request in the body of the first.
            raw("POST /open HTTP/1.1\r\n\r\nGET /kept HTTP/1.1"),
            // Not every server resolves the dots, and the oldest HTTP has no version.
            raw("GET /kept/../open HTTP/1.1"),
            raw("GET /kept"),
            raw("GET /open HTTP/1.1"),
        ];
        let context = rever_tools_api::tool::ToolContext::for_tests();
        let mut grpc = Vec::new();
        // The second one would be judged as an address of another host.
        for path in ["/kept/Get", "@a.test/open"] {
            let args = serde_json::json!({
                "target": format!("127.0.0.1:{port}"), "path": path, "fields": [], "timeoutMs": 200,
            });
            let tool = &crate::grpc_call::GrpcCall;
            grpc.push(rever_tools_api::tool::Tool::call(tool, &context, args).await);
        }
        let by_hand = send_verified(&spec(&url("/kept/hand"), "GET"), second).await;
        clear_rules();
        assert!(
            kept.error
                .is_some_and(|error| error.contains("Out of scope"))
        );
        assert_eq!((kept.status, moved.status), (0, 302));
        let refused = raws.map(|raw| raw.is_err_and(|error| error.contains("scope")));
        assert_eq!(refused, [true, true, true, true, true, false]);
        assert!(grpc.iter().all(|answer| answer.is_error));
        assert_eq!(by_hand.status, 200);
        let asked = asked.lock().unwrap();
        let lines: Vec<&str> = asked
            .iter()
            .filter_map(|text| text.lines().next())
            .collect();
        assert_eq!(
            lines,
            [
                "GET /moved HTTP/1.1",
                "GET /open HTTP/1.1",
                "GET /kept/hand HTTP/1.1"
            ]
        );
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_raw_socket_stays_in_the_scope_of_a_running_scan() {
        let _serial = serial();
        // One host with all its ports: other tests of this process send there meanwhile.
        rever_scope::scope::begin_scan_scope(&["localhost"]);
        let wait = Duration::from_millis(200);
        let raw = |host: &str| {
            crate::raw_http::send_raw_over_socket(host, 9, b"GET / HTTP/1.1\r\n\r\n", false, wait)
        };
        let (own, other) = (raw("127.0.0.1"), raw("192.0.2.1"));
        let grpc = crate::grpc_call::GrpcCall;
        let args = serde_json::json!({
            "target": "192.0.2.1:9", "path": "/a.B/C", "fields": [], "timeoutMs": 200,
        });
        let context = rever_tools_api::tool::ToolContext::for_tests();
        let grpc = rever_tools_api::tool::Tool::call(&grpc, &context, args).await;
        rever_scope::scope::end_scan_scope::<&str>(&[]);
        let refused = "Out of scope: 192.0.2.1:9 is outside of the scope";
        assert!(!own.is_err_and(|error| error.contains("Out of scope")));
        assert!(other.is_err_and(|error| error.starts_with(refused)));
        assert!(format!("{grpc:?}").contains(refused), "{grpc:?}");
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn active_fence_records_mutating_request_as_204_without_sending() {
        let _serial = serial();
        rever_scope::fence::acquire_fence();
        // A non-loopback POST is a mutation the fence must hold.
        let out = send(
            &spec("https://api.example.com/x", "POST"),
            Duration::from_secs(1),
        )
        .await;
        rever_scope::fence::release_fence();
        assert_eq!(out.status, 204);
        assert!(
            out.error
                .as_deref()
                .unwrap_or("")
                .contains("recorded, not sent")
        );
        assert!(
            rever_scope::fence::get_fence_blocks()
                .iter()
                .any(|b| b.url == "https://api.example.com/x")
        );
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn counts_only_the_requests_that_reached_the_wire() {
        let _serial = serial();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let answered = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0u8; 2048];
            let read = std::io::Read::read(&mut socket, &mut request).unwrap();
            assert!(request[..read].starts_with(b"GET /count HTTP/1.1"));
            std::io::Write::write_all(
                &mut socket,
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
            )
            .unwrap();
        });
        let before = sent_on_this_thread();
        let out = send(
            &spec(&format!("http://127.0.0.1:{port}/count"), "GET"),
            Duration::from_secs(5),
        )
        .await;
        answered.join().unwrap();
        assert_eq!((out.status, sent_on_this_thread()), (204, before + 1));

        // A request the scope refused never left, so it is not counted.
        rever_scope::scope::set_scope(&["allowed.test"]);
        let out = send(&spec("https://evil.test/x", "GET"), Duration::from_secs(1)).await;
        rever_scope::scope::clear_scope();
        assert_eq!((out.status, sent_on_this_thread()), (0, before + 1));
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_body_that_breaks_off_is_an_error_and_not_an_empty_answer() {
        let _serial = serial();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let answered = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0u8; 2048];
            let _ = std::io::Read::read(&mut socket, &mut request).unwrap();
            std::io::Write::write_all(
                &mut socket,
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort",
            )
            .unwrap();
        });
        let out = send(
            &spec(&format!("http://127.0.0.1:{port}/cut"), "GET"),
            Duration::from_secs(5),
        )
        .await;
        answered.join().unwrap();
        assert_eq!(out.status, 200);
        assert!(
            out.error.as_deref().unwrap_or("").contains("response body"),
            "{:?}",
            out.error
        );
        assert!(out.answered());
    }

    /// A site on a port of its own that answers each path with the head `answer` gives
    /// for the port and the path, and what it was asked.
    fn site(
        answer: impl Fn(u16, &str) -> String + Send + 'static,
    ) -> (u16, std::sync::Arc<Mutex<Vec<String>>>) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = std::sync::Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(mut socket) = socket else { return };
                let mut request = [0u8; 4096];
                let read = socket.read(&mut request).unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..read]).into_owned();
                let head = answer(port, request.split(' ').nth(1).unwrap_or_default());
                log.lock().unwrap().push(request);
                let _ = write!(
                    socket,
                    "HTTP/1.1 {head}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
        });
        (port, asked)
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_check_follows_a_redirect_on_the_site_and_never_to_another_host() {
        let _serial = serial();
        for (status, line) in [(302, "302 Found"), (307, "307 Temporary Redirect")] {
            let (other, reached) = site(|_, _| "200 OK".to_owned());
            let away = format!("http://127.0.0.1:{other}/away");
            let to = away.clone();
            // The other spelling of the same site first, and from there away.
            let (port, asked) = site(move |port, path| match path {
                "/start" => format!("{line}\r\nLocation: http://localhost:{port}/next"),
                _ => format!("{line}\r\nLocation: {to}"),
            });
            let mut request = spec(&format!("http://127.0.0.1:{port}/start"), "POST");
            request.body = Some("a=payload".to_owned());
            // Without a scope, and with one that has every port.
            for scope in [None, Some("localhost")] {
                rever_scope::scope::set_scope(scope.as_slice());
                let out = send(&request, Duration::from_secs(5)).await;
                assert_eq!(
                    (out.status, out.redirect(), &out.error),
                    (status, Some(away.as_str()), &None)
                );
            }
            rever_scope::scope::clear_scope();
            assert_eq!(asked.lock().unwrap().len(), 4);
            assert_eq!(*reached.lock().unwrap(), Vec::<String>::new());

            // The Repeater of the user goes on.
            let out = send_verified(&request, Duration::from_secs(5)).await;
            assert_eq!((out.status, out.redirect()), (200, None));
            assert_eq!(reached.lock().unwrap().len(), 1);
            // Not with a login that would go along.
            request
                .headers
                .insert("X-Api-Key".to_owned(), "k".to_owned());
            let out = send_verified(&request, Duration::from_secs(5)).await;
            assert_eq!((out.status, out.redirect()), (status, Some(away.as_str())));
            assert_eq!(reached.lock().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    #[cfg_attr(windows, ignore = "Windows reaches no IPv4 address through IPv6")]
    async fn a_redirect_of_a_check_is_judged_before_it_is_followed() {
        use rever_scope::fence::{OwnSiteScan, judge_tools, set_own_site_scan, tool_writes};
        let _serial = serial();
        let (port, asked) = site(|_, path| {
            let (line, to) = match path {
                "/notes" => ("307 Temporary Redirect", "/orders"),
                "/leave" => ("302 Found", "/logout"),
                "/drafts" => ("307 Temporary Redirect", "/drafts/new"),
                _ => return "200 OK".to_owned(),
            };
            format!("{line}\r\nLocation: {to}")
        });
        // An address of this computer that no rule takes for loopback.
        let host = format!("[::ffff:7f00:1]:{port}");
        let base = format!("http://{host}");
        rever_scope::fence::set_owned_hosts(&[host]);
        set_own_site_scan(Some(OwnSiteScan::Forms(base.clone())));
        judge_tools();
        let mut answers = Vec::new();
        for (method, path) in [("POST", "/notes"), ("GET", "/leave"), ("POST", "/drafts")] {
            let request = spec(&format!("{base}{path}"), method);
            let out = send(&request, Duration::from_secs(5)).await;
            answers.push((out.status, out.redirect().map(str::to_owned)));
        }
        let writes = tool_writes().0.into_iter();
        let writes: Vec<_> = writes.map(|sent| (sent.write.url, sent.status)).collect();
        set_own_site_scan(None);
        rever_scope::fence::clear_owned_hosts();
        let to = |path: &str| Some(path.to_owned());
        assert_eq!(
            answers,
            [(307, to("/orders")), (302, to("/logout")), (200, None)]
        );
        let asked = asked.lock().unwrap();
        let asked: Vec<&str> = asked
            .iter()
            .filter_map(|request| request.split(" HTTP").next())
            .collect();
        assert_eq!(
            asked,
            [
                "POST /notes",
                "GET /leave",
                "POST /drafts",
                "POST /drafts/new"
            ]
        );
        let kept = [("/notes", 307), ("/drafts", 307), ("/drafts/new", 200)];
        assert_eq!(
            writes,
            kept.map(|(path, status)| (format!("{base}{path}"), Some(status)))
        );
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_request_without_an_answer_is_counted() {
        let _serial = serial();
        let (port, _) = site(|_, path| match path {
            "/busy" => "503 Service Unavailable".to_owned(),
            "/broken" => "500 Internal Server Error".to_owned(),
            _ => "200 OK".to_owned(),
        });
        // Takes the connection and closes it.
        let closing = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closes = closing.local_addr().unwrap().port();
        std::thread::spawn(move || closing.incoming().for_each(drop));
        let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let nobody = gone.local_addr().unwrap().port();
        drop(gone);
        let wait = Duration::from_secs(5);
        for (port, path, unanswered) in [
            (port, "/", 0),
            (port, "/broken", 0),
            (port, "/busy", 1),
            (closes, "/", 1),
            (nobody, "/", 1),
        ] {
            let before = unanswered_on_this_thread();
            let url = format!("http://127.0.0.1:{port}{path}");
            send(&spec(&url, "GET"), wait).await;
            assert_eq!(unanswered_on_this_thread(), before + unanswered, "{path}");
            let raw = format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n");
            let _ = crate::send_raw_over_socket("127.0.0.1", port, raw.as_bytes(), false, wait);
            let both = before + 2 * unanswered;
            assert_eq!(unanswered_on_this_thread(), both, "raw {path}");
        }
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn work_hears_how_many_of_its_requests_had_no_answer_and_why() {
        let _serial = serial();
        let (site, _) = site(|_, path| match path {
            "/busy" => "503 Service Unavailable".to_owned(),
            "/no" => "403 Forbidden".to_owned(),
            _ => "200 OK".to_owned(),
        });
        let closing = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closes = closing.local_addr().unwrap().port();
        std::thread::spawn(move || closing.incoming().for_each(drop));
        // Nobody takes its connections, so nobody answers them.
        let mute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let says_nothing = mute.local_addr().unwrap().port();
        for (port, path, wait, why) in [
            (site, "/", 5_000, None),
            (site, "/no", 5_000, None),
            (site, "/busy", 5_000, Some(SILENCE[4])),
            (closes, "/", 5_000, Some(SILENCE[3])),
            (says_nothing, "/", 300, Some(SILENCE[2])),
            // Nobody listens on port 1.
            (1, "/", 5_000, Some(SILENCE[1])),
        ] {
            let wait = Duration::from_millis(wait);
            let ((), answers) = with_answers(async {
                let url = format!("http://127.0.0.1:{port}{path}");
                send(&spec(&url, "GET"), wait).await;
                let raw = format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n");
                let _ = crate::send_raw_over_socket("127.0.0.1", port, raw.as_bytes(), false, wait);
            })
            .await;
            let expected = Answers {
                asked: 2,
                silent: 2 * usize::from(why.is_some()),
                refused: 2 * usize::from(path == "/no"),
                reasons: why.into_iter().collect(),
            };
            assert_eq!(answers, expected, "{port}{path}");
        }
    }

    /// The status alone is no answer, and the report has a sentence for each reason.
    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn an_answer_that_did_not_come_whole_says_why() {
        use std::io::{Read as _, Write as _};
        let _serial = serial();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut open = Vec::new();
            for mut socket in listener.incoming().flatten() {
                let mut request = [0u8; 2048];
                let read = socket.read(&mut request).unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..read]);
                let (reply, closes) = match request.split(' ').nth(1).unwrap_or_default() {
                    "/cut" => ("200 OK\r\nContent-Length: 9\r\n\r\nhalf", true),
                    "/stalls" => ("200 OK\r\nContent-Length: 9\r\n\r\nhalf", false),
                    "/chunks" => (
                        "200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
                        false,
                    ),
                    _ => (
                        "302 Found\r\nLocation: /circle\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        true,
                    ),
                };
                let _ = write!(socket, "HTTP/1.1 {reply}");
                if !closes {
                    open.push(socket);
                }
            }
        });
        for (path, wait, silent, why) in [
            ("/cut", 5_000, 2, Some(SILENCE[3])),
            ("/stalls", 300, 2, Some(SILENCE[2])),
            ("/chunks", 300, 0, None),
            // The raw request follows no redirect, so it has its answer.
            ("/circle", 5_000, 1, Some(SILENCE[5])),
        ] {
            let wait = Duration::from_millis(wait);
            let (out, answers) = with_answers(async {
                let raw = format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n");
                let _ = crate::send_raw_over_socket("127.0.0.1", port, raw.as_bytes(), false, wait);
                send(
                    &spec(&format!("http://127.0.0.1:{port}{path}"), "GET"),
                    wait,
                )
                .await
            })
            .await;
            assert_eq!(out.silent(), silent > 0, "{path}: {out:?}");
            let expected = Answers {
                asked: 2,
                silent,
                refused: 0,
                reasons: why.into_iter().collect(),
            };
            assert_eq!(answers, expected, "{path}");
        }
    }

    /// The words of a gate say why, and silence is something else.
    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_request_that_a_gate_held_is_not_one_without_an_answer() {
        let _serial = serial();
        rever_scope::fence::acquire_fence();
        let wait = Duration::from_secs(5);
        let (held, answers) = with_answers(async {
            let write = send(&spec("https://shop.invalid/orders", "POST"), wait).await;
            send(&spec("http://127.0.0.1:1/", "GET"), wait).await;
            write
        })
        .await;
        rever_scope::fence::release_fence();
        assert_eq!(held.status, 204, "{held:?}");
        assert_eq!((answers.asked, answers.silent), (1, 1));
        assert_eq!(answers.reasons, [SILENCE[1]]);
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_request_that_is_sent_once_follows_no_redirect() {
        let _serial = serial();
        let (port, asked) = site(|_, path| match path {
            "/form" => "303 See Other\r\nLocation: /done".to_owned(),
            _ => "200 OK".to_owned(),
        });
        let request = spec(&format!("http://127.0.0.1:{port}/form"), "POST");
        let out = send_once(&request, Duration::from_secs(5)).await;
        assert_eq!((out.status, out.header("location")), (303, Some("/done")));
        assert_eq!((out.answered(), &out.error), (true, &None));
        assert_eq!(asked.lock().unwrap().len(), 1);
    }

    /// A throwaway self-signed certificate for 127.0.0.1 and its key, DER in
    /// base64. It signs nothing outside this test.
    const TEST_CERT: &str = "MIIBfTCCASKgAwIBAgIUOCgOTw70H5wRk4mmb9ZjCCpkH2IwCgYIKoZIzj0EAwIwFTETMBEGA1UEAwwKcmV2ZXItdGVzdDAgFw0yNjEyMDkwMjE4NDdaGA8yMTI2MTExNTAyMTg0N1owFTETMBEGA1UEAwwKcmV2ZXItdGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABMdPrFvr/wA8QOQIcTc4SDCh6NN+Oi/upY7PMif0fFxXhTpnPkEyRi9W5CWS9ErrXMNyoS5Y0rPsXHYcFjuxxyKjTjBMMB0GA1UdDgQWBBR22IB4yQP5bH7p4PL8rGogAFrF1TAPBgNVHRMBAf8EBTADAQH/MBoGA1UdEQQTMBGHBH8AAAGCCWxvY2FsaG9zdDAKBggqhkjOPQQDAgNJADBGAiEA9IX4GgMgt0otCe0fSP+4dP16dXBH94TWma3eGiBaZLQCIQCELBXgkfcZ5wElHqSQEDXFRRlbMTo00oJ/hkTHjL3FLw==";
    const TEST_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg1ztLTQyZnDiUmSxTIojj7VOSziJ7VwN7dEfICEDs+iyhRANCAATHT6xb6/8APEDkCHE3OEgwoejTfjov7qWOzzIn9HxcV4U6Zz5BMkYvVuQlkvRK61zDcqEuWNKz7Fx2HBY7scci";

    /// An HTTPS server on loopback with the self-signed certificate. It answers
    /// 200 to every connection whose handshake completes.
    async fn self_signed_server() -> u16 {
        use base64::Engine as _;
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let der = |text: &str| {
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .unwrap()
        };
        let key = rustls_pki_types::PrivatePkcs8KeyDer::from(der(TEST_KEY));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der(TEST_CERT).into()], key.into())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                // A client that rejects the certificate ends the handshake.
                let Ok(mut tls) = acceptor.accept(socket).await else {
                    continue;
                };
                let mut request = [0u8; 2048];
                let _ = tls.read(&mut request).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = tls.shutdown().await;
            }
        });
        port
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn verified_send_refuses_self_signed_certificate_that_probe_send_accepts() {
        let _serial = serial();
        let port = self_signed_server().await;
        let request = spec(&format!("https://127.0.0.1:{port}/x"), "GET");

        let verified = send_verified(&request, Duration::from_secs(5)).await;
        assert_eq!(verified.status, 0);
        assert!(verified.error.is_some());
        assert_eq!(verified.no_answer, Some(NoAnswer::Certificate));

        let probe = send(&request, Duration::from_secs(5)).await;
        assert_eq!((probe.status, probe.body.as_str()), (200, "ok"));
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn verified_send_keeps_the_fence() {
        let _serial = serial();
        let (port, _) = site(|_, _| "302 Found\r\nLocation: http://192.0.2.1/".to_owned());
        rever_scope::fence::acquire_fence();
        // It goes on to any host, but to no address that no request may reach.
        let start = spec(&format!("http://127.0.0.1:{port}/start"), "GET");
        let led = send_verified(&start, Duration::from_secs(2)).await;
        let out = send_verified(
            &spec("https://api.example.com/x", "DELETE"),
            Duration::from_secs(1),
        )
        .await;
        rever_scope::fence::release_fence();
        assert_eq!(out.status, 204);
        assert!(
            out.error
                .as_deref()
                .unwrap_or("")
                .contains("recorded, not sent")
        );
        assert_eq!((led.status, led.error), (302, None));
        // A held request is a 204 that never left: it is not an answer.
        assert!(!out.answered());
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn hand_sent_request_carries_session_headers_and_needs_no_cors_reply() {
        let _serial = serial();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let read = std::io::Read::read(&mut socket, &mut request).unwrap();
            // No Access-Control-Allow-* header: a page on another origin could not
            // read this reply through `fetch`.
            std::io::Write::write_all(
                &mut socket,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            )
            .unwrap();
            String::from_utf8_lossy(&request[..read]).to_lowercase()
        });
        let typed = [
            ("Host", "captured.example"),
            ("Cookie", "sid=abc"),
            ("Authorization", "Bearer t0ken"),
            ("Origin", "https://app.example.com"),
            ("Referer", "https://app.example.com/page"),
            ("sec-fetch-mode", "cors"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
        let request = crate::request_spec::replay_spec(
            format!("http://127.0.0.1:{port}/api/items"),
            "post",
            typed,
            Some("{\"a\":1}".to_owned()),
        );
        let out = send_verified(&request, Duration::from_secs(5)).await;
        let received = server.join().unwrap();
        assert_eq!((out.status, out.body.as_str()), (200, "ok"));
        for line in [
            "post /api/items http/1.1",
            "cookie: sid=abc",
            "authorization: bearer t0ken",
            "origin: https://app.example.com",
            "referer: https://app.example.com/page",
            "sec-fetch-mode: cors",
            &format!("host: 127.0.0.1:{port}"),
        ] {
            assert!(received.contains(line), "{line} is missing in:\n{received}");
        }
        assert!(!received.contains("captured.example"), "{received}");
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_send_without_an_answer_names_the_usual_case() {
        let _serial = serial();
        // Taken and never answered, and the port of nobody.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = |listener: &std::net::TcpListener| listener.local_addr().unwrap().port();
        let nobody = port(&std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let mut cases = Vec::new();
        for port in [port(&silent), nobody] {
            let request = spec(&format!("http://127.0.0.1:{port}/"), "GET");
            // Windows tries a port of nobody for two seconds.
            let limit = if cfg!(windows) && port == nobody {
                20_000
            } else {
                200
            };
            let out = send_verified(&request, Duration::from_millis(limit)).await;
            // The one that was taken can have been read.
            assert_eq!(out.unsent, port == nobody);
            cases.push(out.no_answer);
        }
        // A lookup that finds nothing, without asking a name server.
        struct Nothing;
        impl reqwest::dns::Resolve for Nothing {
            fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
                Box::pin(async { Err("no such name".into()) })
            }
        }
        let client = reqwest::Client::builder().dns_resolver(Arc::new(Nothing));
        let sent = client.build().unwrap().get("http://shop.test/").send();
        cases.push(NoAnswer::of(&sent.await.unwrap_err()));
        assert_eq!(
            cases,
            [NoAnswer::TimedOut, NoAnswer::Refused, NoAnswer::NoHost].map(Some)
        );
    }

    // The clock goes on to the next timer as soon as nothing else is left to do.
    #[tokio::test(start_paused = true)]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_connection_that_never_comes_about_is_no_sent_request() {
        let _serial = serial();
        // It is taken, and nobody ever answers the TLS greeting.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = silent.local_addr().unwrap().port();
        let request = spec(&format!("https://127.0.0.1:{port}/"), "POST");
        let started = tokio::time::Instant::now();
        let out = send_verified(&request, Duration::from_secs(30)).await;
        assert_eq!(
            (out.status, out.no_answer, out.unsent),
            (0, Some(NoAnswer::TimedOut), true)
        );
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_request_that_was_redirected_counts_as_sent() {
        let _serial = serial();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            // Nobody is there for the second request.
            drop(listener);
            let mut request = [0u8; 4096];
            let _ = std::io::Read::read(&mut socket, &mut request).unwrap();
            let answer = "HTTP/1.1 307 Moved\r\nLocation: /b\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            std::io::Write::write_all(&mut socket, answer.as_bytes()).unwrap();
        });
        let request = spec(&format!("http://127.0.0.1:{port}/a"), "POST");
        let out = send_verified_same_origin(&request, Duration::from_secs(5)).await;
        server.join().unwrap();
        assert_eq!(
            (out.status, out.no_answer, out.unsent),
            (0, Some(NoAnswer::Refused), false)
        );
    }

    #[test]
    fn a_body_that_is_no_text_is_told_from_one_that_has_the_character_for_it() {
        let of = |text: &str, lossy| (text.to_owned(), lossy);
        assert_eq!(text_of(b"caf\xc3\xa9", false), of("caf\u{e9}", false));
        assert_eq!(text_of(b"\x89PNG", false), of("\u{fffd}PNG", true));
        // A site can send the character itself.
        assert_eq!(text_of("\u{fffd}".as_bytes(), false), of("\u{fffd}", false));
        // The cut went through a character.
        assert_eq!(text_of(b"caf\xc3", true), of("caf", false));
        assert_eq!(text_of(b"caf\xc3", false), of("caf\u{fffd}", true));
        assert_eq!(
            text_of(b"\xffcaf\xc3", true),
            of("\u{fffd}caf\u{fffd}", true)
        );
    }

    #[test]
    fn header_lookup_ignores_case() {
        let out = SendOutcome {
            headers: vec![("x-injected".to_owned(), "1".to_owned())],
            ..SendOutcome::default()
        };
        assert_eq!(out.header("X-Injected"), Some("1"));
        assert_eq!(out.header("missing"), None);
    }
}
