//! Three tools for broken
//! authorization, replayed over a RAW socket because browser fetch cannot
//! override the `Cookie` header (forbidden) nor drop httpOnly cookies
//! (`credentials:include` re-attaches them), which these auth tests must control:
//! - `noauth_probe`: broken authentication (OWASP API2).
//! - `redteam_alt_session_set`: store a second tenant's cookie for `idor_probe`.
//! - `idor_probe`: BOLA / IDOR (broken object-level authorization).
//!
//! Gated to loopback / lab hosts, like `raw_http`.

use std::time::Duration;

use rever_core::traffic::Headers;
use rever_scope::fence::{is_lab_host, is_loopback_host};
use rever_scope::redteam_tenants::{
    get_alt_authorization, get_alt_session, set_alt_authorization, set_alt_session,
};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{
    RequestSpec, build_request_spec, measured, parse_raw_response, raw_request_of, restore_marker,
    send_raw_over_socket, unanswered_on_this_thread,
};
use serde_json::{Value, json};
use url::Url;

use crate::args::{text, validate};
use crate::{pretty, schema};

const RAW_TIMEOUT: Duration = Duration::from_secs(8);

/// A raw-socket replay result.
struct RawReply {
    label: &'static str,
    status: u16,
    body: String,
    bytes: usize,
    /// Whether it is no answer to the question: none came, it broke off, or the server answers
    /// nobody right now. That is no denial.
    silent: bool,
}

/// Copy request headers, drop the ones `build_raw_request` manages and the two
/// that carry a credential, then set the credentials given (absent when `None`).
pub(crate) fn with_credentials(
    headers: &Headers,
    cookie: Option<&str>,
    authorization: Option<&str>,
) -> Vec<(String, String)> {
    const DROP: [&str; 5] = [
        "cookie",
        "authorization",
        "host",
        "content-length",
        "connection",
    ];
    let mut out: Vec<(String, String)> = headers
        .iter()
        .filter(|(name, _)| !DROP.contains(&name.to_ascii_lowercase().as_str()))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    if let Some(cookie) = cookie {
        out.push(("Cookie".to_owned(), cookie.to_owned()));
    }
    if let Some(authorization) = authorization {
        out.push(("Authorization".to_owned(), authorization.to_owned()));
    }
    out
}

/// The value of the header named `name`, whatever its case.
pub(crate) fn header(headers: &Headers, name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
}

/// The Cookie header value already on the captured request, if any.
fn original_cookie(headers: &Headers) -> Option<String> {
    header(headers, "cookie")
}

/// What a request is authenticated with: a session cookie, an `Authorization`
/// header (a token API has no cookie), or both.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Credentials {
    cookie: Option<String>,
    authorization: Option<String>,
}

impl Credentials {
    fn exists(&self) -> bool {
        self.cookie.is_some() || self.authorization.is_some()
    }

    /// The same kinds of credential with garbage values: the negative control.
    fn garbage(&self) -> Self {
        Self {
            cookie: self.cookie.as_deref().map(bogus_cookie),
            authorization: self.authorization.as_deref().map(bogus_authorization),
        }
    }
}

/// A whitespace-stripped head of the body — enough to tell two JSON resources
/// apart without being fooled by formatting.
fn fingerprint(b: &str) -> String {
    b.chars().filter(|c| !c.is_whitespace()).take(400).collect()
}

/// Whether `b` returned the same distinctive resource as `a`.
fn same_resource(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let fa = fingerprint(a);
    if fa.chars().count() < 20 {
        return false; // too small to be a distinctive resource
    }
    let fb: String = b.chars().filter(|c| !c.is_whitespace()).collect();
    if fingerprint(b) == fa {
        return true;
    }
    let head: String = fa.chars().take(64).collect();
    fb.contains(&head)
}

/// Same cookie names, garbage values — the negative control for broken auth.
fn bogus_cookie(owner: &str) -> String {
    owner
        .split(';')
        .map(|p| match p.find('=') {
            None => p.to_owned(),
            Some(i) => format!("{}=reverbogus0", p[..i].trim()),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// An `Authorization` value with its scheme kept and its secret replaced.
fn bogus_authorization(owner: &str) -> String {
    match owner
        .split_once(' ')
        .filter(|(_, secret)| !secret.is_empty())
    {
        Some((scheme, _)) if scheme.eq_ignore_ascii_case("basic") => {
            "Basic cmV2ZXJib2d1czA=".to_owned()
        }
        Some((scheme, _)) => format!("{scheme} reverbogus0"),
        None => "reverbogus0".to_owned(),
    }
}

fn ok_2xx(status: u16) -> bool {
    (200..300).contains(&status)
}

/// BOLA decision: confirmed when the cross-tenant session reads the same
/// resource anonymous could not.
fn idor_decision(baseline: &RawReply, noauth: &RawReply, cross: &RawReply) -> (bool, String) {
    if !ok_2xx(baseline.status) {
        return (
            false,
            format!(
                "baseline {}: the resource isn't readable even as its owner — can't assess BOLA (bad requestId or expired owner cookie).",
                baseline.status
            ),
        );
    }
    if ok_2xx(noauth.status) && same_resource(&baseline.body, &noauth.body) {
        return (
            false,
            format!(
                "no-auth replay returned the same resource ({}): it is readable with NO session at all — that's a public-exposure / broken-auth leak, not object-level auth. Find out whether it is meant to be public.",
                noauth.status
            ),
        );
    }
    if ok_2xx(cross.status) && same_resource(&baseline.body, &cross.body) {
        if noauth.silent {
            return (false, unanswered_note(noauth));
        }
        return (
            true,
            format!(
                "the alternate tenant's session read the owner's resource (HTTP {}, same body) while anonymous was denied ({}) — the server authorizes on the object id alone. BOLA/IDOR confirmed (cross-tenant data access).",
                cross.status, noauth.status
            ),
        );
    }
    if cross.silent {
        return (false, unanswered_note(cross));
    }
    // The start of the owner's answer is enough for a match, and a denial needs none of it.
    if baseline.silent && ok_2xx(cross.status) {
        return (false, unanswered_note(baseline));
    }
    let suffix = if ok_2xx(cross.status) {
        " with a different body"
    } else {
        ""
    };
    (
        false,
        format!(
            "cross-tenant session got {}{suffix}: the resource appears scoped to its owner.",
            cross.status
        ),
    )
}

fn unanswered_note(reply: &RawReply) -> String {
    format!(
        "the {} request got no whole answer (HTTP {}), so nothing is proven: inconclusive, try again later.",
        reply.label, reply.status
    )
}

/// What the requests of a check say.
struct Verdict {
    confirmed: bool,
    /// Not proven, and worth a look by a person.
    candidate: bool,
    note: String,
    replies: Vec<RawReply>,
}

impl Verdict {
    /// The result of the tool, with the verdict under `key`.
    fn result(&self, key: &str) -> Value {
        let mut result = json!({
            key: self.confirmed,
            "note": self.note,
            "results": results_json(&self.replies),
        });
        if self.candidate {
            result["vulnerable"] = json!(false);
            result["findings"] = json!([{
                "title": "The call may work without a valid session",
                "status": "candidate",
                "severity": "medium",
            }]);
        }
        result
    }
}

/// Asks the three requests of a check and decides. A denial that is only another body with
/// a 2xx is also what a public page looks like that changes by itself, so then all three
/// are asked once more and have to say the same. Not so when the call may change something
/// (`reads` is false): then the third answer has to be the first one again, which no clock
/// and no new id is after another one in between. Else it is a candidate.
fn decide(
    reads: bool,
    ask: impl Fn() -> [RawReply; 3],
    decision: fn(&RawReply, &RawReply, &RawReply) -> (bool, String),
) -> Verdict {
    let first = ask();
    let (confirmed, note) = decision(&first[0], &first[1], &first[2]);
    let same =
        |asked: &[RawReply; 3]| [1, 2].map(|at| same_resource(&asked[0].body, &asked[at].body));
    let came_back = same(&first) == [false, true];
    let denied = !first.iter().all(|reply| ok_2xx(reply.status));
    if !confirmed || denied || (!reads && came_back) {
        return Verdict {
            confirmed,
            candidate: false,
            note,
            replies: first.into(),
        };
    }
    if !reads {
        return Verdict {
            confirmed: false,
            candidate: true,
            note: "Not proven: without a credential the call got the answer of the owner, and with a GARBAGE one another answer with a 2xx. It may change something, so it was not sent again to see whether that answer is a denial or only changed by itself. Compare the two answers.".to_owned(),
            replies: first.into(),
        };
    }
    let second = ask();
    let again = decision(&second[0], &second[1], &second[2]).0 && same(&first) == same(&second);
    Verdict {
        confirmed: again,
        candidate: false,
        note: if again {
            note
        } else {
            "the answers did not differ the same way when asked again: the page changes by itself, so nothing is proven.".to_owned()
        },
        replies: first.into_iter().chain(second).collect(),
    }
}

/// Whether a call only reads, so that it can be sent once more.
fn only_reads(method: &str) -> bool {
    ["GET", "HEAD"]
        .iter()
        .any(|reading| method.eq_ignore_ascii_case(reading))
}

/// Broken-auth decision. Confirmed when the request without a credential returns
/// the same protected resource and a garbage credential is denied, or when a garbage
/// credential returns it and no credential is denied: the server does not check what
/// it is given. Served both ways it ignores identity altogether, which is a public
/// endpoint, not proven broken authentication.
fn noauth_decision(baseline: &RawReply, noauth: &RawReply, bogus: &RawReply) -> (bool, String) {
    if !ok_2xx(baseline.status) {
        return (
            false,
            format!(
                "baseline {}: the resource isn't readable even with the owner's credential — can't assess (bad requestId, or no owner session for this origin).",
                baseline.status
            ),
        );
    }
    let none_ok = ok_2xx(noauth.status) && same_resource(&baseline.body, &noauth.body);
    let garbage_ok = ok_2xx(bogus.status) && same_resource(&baseline.body, &bogus.body);
    match (none_ok, garbage_ok) {
        (true, false) if bogus.silent => (false, unanswered_note(bogus)),
        (false, _) if noauth.silent => (false, unanswered_note(noauth)),
        // The start of the owner's answer is enough for a match, and a denial needs none of it.
        (false, false) if baseline.silent && [noauth, bogus].iter().any(|r| ok_2xx(r.status)) => {
            (false, unanswered_note(baseline))
        }
        (true, true) => (
            false,
            format!(
                "served identically with NO credential AND a garbage one (HTTP {}/{}) — the endpoint ignores identity, consistent with PUBLIC-BY-DESIGN, not proven broken auth. Find out whether it is meant to be public.",
                noauth.status, bogus.status
            ),
        ),
        (true, false) => (
            true,
            format!(
                "the resource is returned with NO credential (HTTP {}, same body as the owner) while a GARBAGE one is not served it (HTTP {}). The server enforces a credential on this path but the request without one bypasses it. Broken auth (API2) confirmed over a raw socket.",
                noauth.status, bogus.status
            ),
        ),
        (false, true) => (
            true,
            format!(
                "a GARBAGE credential is served the owner's resource (HTTP {}, same body) while a request without one is not served it (HTTP {}). The server does not validate the credential it is given. Broken auth (API2) confirmed over a raw socket.",
                bogus.status, noauth.status
            ),
        ),
        (false, false) => {
            let suffix = if ok_2xx(noauth.status) {
                " with a different/empty body"
            } else {
                ""
            };
            (
                false,
                format!(
                    "a request without a credential got {}{suffix}: authentication is enforced (not broken auth).",
                    noauth.status
                ),
            )
        }
    }
}

/// Rebuild the captured request over a raw socket with `credentials`.
fn raw_replay(
    base: &RequestSpec,
    u: &Url,
    credentials: &Credentials,
    label: &'static str,
) -> RawReply {
    let host = u.host_str().unwrap_or("");
    let port = u
        .port_or_known_default()
        .unwrap_or(if u.scheme() == "https" { 443 } else { 80 });
    let tls = u.scheme() == "https";
    let path_and_search = match u.query() {
        Some(q) => format!("{}?{q}", u.path()),
        None => u.path().to_owned(),
    };
    let headers = with_credentials(
        &base.headers,
        credentials.cookie.as_deref(),
        credentials.authorization.as_deref(),
    );
    let host_line = format!("{host}:{port}");
    let payload = raw_request_of(base, &path_and_search, &headers, &host_line);
    let before = unanswered_on_this_thread();
    let raw = send_raw_over_socket(host, port, &payload, tls, RAW_TIMEOUT).unwrap_or_default();
    let parsed = parse_raw_response(&raw);
    RawReply {
        label,
        status: parsed.status,
        bytes: parsed.body.chars().count(),
        body: parsed.body,
        silent: unanswered_on_this_thread() > before,
    }
}

/// Build the base spec from the store and parse its URL, or return a tool error.
/// On success also checks the loopback / lab gate.
async fn base_and_url(
    ctx: &ToolContext,
    request_id: &str,
    tool: &str,
) -> Result<(RequestSpec, Url), ToolResult> {
    let base = {
        let store = ctx
            .traffic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match build_request_spec(&store, Some(request_id), None) {
            Ok(spec) => restore_marker(spec),
            Err(error) => return Err(err(error)),
        }
    };
    let Ok(u) = Url::parse(&base.url) else {
        return Err(err(format!(
            "captured request has no valid URL: {}",
            base.url
        )));
    };
    if !is_loopback_host(&base.url) && !is_lab_host(&base.url) {
        let host = u.host_str().unwrap_or("");
        return Err(err(format!(
            "{tool} sends raw sockets, gated to loopback / lab hosts; {host} is neither. Mark it a lab target if you own it."
        )));
    }
    Ok((base, u))
}

/// The owner's live session cookies from the logged-in partition (httpOnly
/// included) — captured XHRs often omit the Cookie header.
pub(crate) async fn partition_cookie_header(ctx: &ToolContext, url: &str) -> Option<String> {
    let cookies = ctx.browser.cookies(url).await.ok()?;
    if cookies.is_empty() {
        return None;
    }
    Some(
        cookies
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; "),
    )
}

fn results_json(replies: &[RawReply]) -> Value {
    json!(
        replies
            .iter()
            .map(|r| json!({ "label": r.label, "status": r.status, "bytes": r.bytes }))
            .collect::<Vec<_>>()
    )
}

pub struct NoauthProbe;

impl Tool for NoauthProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "noauth_probe",
            "Confirm broken authentication (OWASP API2). Use it instead of replay_request with a blanked cookie, which CANNOT drop httpOnly session cookies and so reports false \"no-auth 200\"s. Sends the captured request three times over a raw socket: with the owner's credential (the captured Cookie and Authorization headers, else the logged-in partition's cookies), with NO credential (no Cookie and Authorization; a token in another header still goes along), and with a GARBAGE one. Confirmed when no credential gets the SAME protected resource and garbage is denied, or when garbage gets it and no credential is denied. Served both ways, the endpoint is public by design and NOT confirmed. When the denial is only another body, all three are asked once more for a GET; a call that may change something is not sent again and is a candidate unless garbage got the very answer of the owner. Loopback / lab hosts only.",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured authenticated request to a protected resource" },
                    "ownerCookie": { "type": "string", "description": "Owner Cookie value (defaults to the logged-in partition session)" }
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
            let (base, u) = match base_and_url(ctx, &request_id, "noauth_probe").await {
                Ok(pair) => pair,
                Err(refusal) => return refusal,
            };
            let owner = owner_credentials(ctx, &args, &base).await;
            if !owner.exists() {
                return err(
                    "no owner credential available (the capture has neither a Cookie nor an Authorization header, and the partition has no cookie for this origin) — pass ownerCookie.",
                );
            }
            // The three are compared: a pause of the site comes before them.
            let _measured = measured().await;
            let ask = || {
                [
                    raw_replay(&base, &u, &owner, "baseline"),
                    raw_replay(&base, &u, &Credentials::default(), "noauth"),
                    raw_replay(&base, &u, &owner.garbage(), "bogus"),
                ]
            };
            let verdict = decide(only_reads(&base.method), ask, noauth_decision);
            ok(pretty(&verdict.result("brokenAuth")))
        })
    }
}

pub struct RedteamAltSessionSet;

impl Tool for RedteamAltSessionSet {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "redteam_alt_session_set",
            "Store a SECOND tenant's session Cookie for idor_probe to use as the cross-tenant attacker. Call this during auth bootstrap after registering + logging in a throwaway account: read its Cookie (cookie_list), then pass the full `Cookie:` header value here, or the `Authorization:` value of a site that signs in with a header. idor_probe then replays owner resources with it to confirm cross-tenant access.",
            schema(
                json!({
                    "cookie": { "type": "string", "description": "The full Cookie header value of the alternate (attacker) tenant session" },
                    "authorization": { "type": "string", "description": "Its Authorization header value, e.g. \"Bearer <token>\"" }
                }),
                &[],
            ),
        )
    }

    fn call<'a>(&'a self, _ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            let (cookie, header) = (text(&args, "cookie"), text(&args, "authorization"));
            let given = |value: Option<&str>| value.is_some_and(|value| !value.trim().is_empty());
            if !given(cookie) && !given(header) {
                return err("pass cookie or authorization");
            }
            set_alt_session(cookie);
            set_alt_authorization(header);
            ok(
                "alternate-tenant session stored — idor_probe will use it as the cross-tenant attacker.",
            )
        })
    }
}

pub struct IdorProbe;

impl Tool for IdorProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "idor_probe",
            "Confirm BOLA / IDOR (broken object-level authorization) at an authenticated resource — the active test for UUID/id-keyed cookie-auth APIs where injection probes do not apply. Replays the captured OWNER request three ways over a raw socket: with the owner's cookie and Authorization header (baseline), with neither (noauth), and with what redteam_alt_session_set stored of the alternate tenant alone (cross). Confirms BOLA when the cross-tenant session reads the same resource that anonymous could not; when anonymous got only another body, all three are asked once more for a GET. Needs an alternate-tenant session (set it first) and a captured authenticated request. Gated to loopback / lab hosts.",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured authenticated request to a UUID/id-keyed resource (the owner baseline)" },
                    "altCookie": { "type": "string", "description": "Alternate-tenant Cookie value (defaults to the one set via redteam_alt_session_set)" },
                    "ownerCookie": { "type": "string", "description": "Owner Cookie value, if the captured request did not carry one" }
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
            let (base, u) = match base_and_url(ctx, &request_id, "idor_probe").await {
                Ok(pair) => pair,
                Err(refusal) => return refusal,
            };
            let given = text(&args, "altCookie").map(str::to_owned);
            let other = Credentials {
                authorization: get_alt_authorization().filter(|_| given.is_none()),
                cookie: given.or_else(get_alt_session),
            };
            if !other.exists() {
                return err(
                    "no alternate-tenant session: register a 2nd throwaway account, read its cookie (cookie_list), then redteam_alt_session_set({ cookie }) — or pass altCookie here.",
                );
            }
            let owner = owner_credentials(ctx, &args, &base).await;
            if !owner.exists() {
                return err(
                    "no owner credential for the baseline (the capture has neither a Cookie nor an Authorization header, and the partition has none for this origin) — pass ownerCookie.",
                );
            }
            // The three are compared: a pause of the site comes before them.
            let _measured = measured().await;
            let ask = || {
                [
                    raw_replay(&base, &u, &owner, "baseline"),
                    raw_replay(&base, &u, &Credentials::default(), "noauth"),
                    raw_replay(&base, &u, &other, "cross"),
                ]
            };
            let verdict = decide(only_reads(&base.method), ask, idor_decision);
            ok(pretty(&verdict.result("bola")))
        })
    }
}

/// The owner's credentials: its cookie (the `ownerCookie` arg, else the captured
/// request's Cookie, else the logged-in partition's cookies) and the captured
/// request's `Authorization` header.
async fn owner_credentials(ctx: &ToolContext, args: &Value, base: &RequestSpec) -> Credentials {
    Credentials {
        cookie: owner_cookie(ctx, args, base).await,
        authorization: header(&base.headers, "authorization"),
    }
}

/// Owner cookie: the `ownerCookie` arg, else the captured request's Cookie, else
/// the logged-in partition's cookies for the origin.
async fn owner_cookie(ctx: &ToolContext, args: &Value, base: &RequestSpec) -> Option<String> {
    if let Some(cookie) = text(args, "ownerCookie") {
        return Some(cookie.to_owned());
    }
    if let Some(cookie) = original_cookie(&base.headers) {
        return Some(cookie);
    }
    partition_cookie_header(ctx, &base.url).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Headers {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn reply(label: &'static str, status: u16, body: &str) -> RawReply {
        RawReply {
            label,
            status,
            body: body.to_owned(),
            bytes: body.len(),
            silent: matches!(status, 0 | 429 | 502..=504),
        }
    }

    #[test]
    fn with_cookie_drops_managed_headers_and_old_cookie_and_sets_new_one() {
        let h = headers(&[
            ("Accept", "application/json"),
            ("Cookie", "old=1"),
            ("Host", "x"),
            ("Content-Length", "5"),
            ("Connection", "keep-alive"),
        ]);
        assert_eq!(
            with_credentials(&h, Some("ats_token=B"), None),
            vec![
                ("Accept".to_owned(), "application/json".to_owned()),
                ("Cookie".to_owned(), "ats_token=B".to_owned()),
            ]
        );
    }

    #[test]
    fn with_cookie_none_sets_no_cookie() {
        assert_eq!(
            with_credentials(
                &headers(&[("Accept", "json"), ("cookie", "old=1")]),
                None,
                None
            ),
            vec![("Accept".to_owned(), "json".to_owned())]
        );
        assert_eq!(
            with_credentials(&headers(&[("COOKIE", "old=1")]), Some("new=2"), None),
            vec![("Cookie".to_owned(), "new=2".to_owned())]
        );
    }

    #[test]
    fn replay_headers_drop_both_credentials_and_set_what_is_given() {
        let h = headers(&[
            ("Accept", "application/json"),
            ("Cookie", "old=1"),
            ("authorization", "Bearer owner-token"),
            ("Host", "x"),
        ]);
        let accept = ("Accept".to_owned(), "application/json".to_owned());
        // A cross-tenant replay carries its own cookie and never the owner's token.
        assert_eq!(
            with_credentials(&h, Some("alt=2"), None),
            vec![accept.clone(), ("Cookie".to_owned(), "alt=2".to_owned())]
        );
        assert_eq!(
            with_credentials(&h, None, Some("Bearer x")),
            vec![
                accept.clone(),
                ("Authorization".to_owned(), "Bearer x".to_owned())
            ]
        );
        assert_eq!(with_credentials(&h, None, None), vec![accept]);
    }

    #[test]
    fn a_garbage_authorization_keeps_the_scheme_and_replaces_the_secret() {
        assert_eq!(
            bogus_authorization("Bearer eyJhbGciOi.payload.sig"),
            "Bearer reverbogus0"
        );
        assert_eq!(
            bogus_authorization("Basic dXNlcjpwYXNz"),
            "Basic cmV2ZXJib2d1czA="
        );
        assert_eq!(bogus_authorization("no-scheme-token"), "reverbogus0");
    }

    #[test]
    fn a_garbage_credential_makes_garbage_of_each_kind_present() {
        let owner = Credentials {
            cookie: Some("session=abc".to_owned()),
            authorization: Some("Bearer abc".to_owned()),
        };
        assert_eq!(
            owner.garbage(),
            Credentials {
                cookie: Some("session=reverbogus0".to_owned()),
                authorization: Some("Bearer reverbogus0".to_owned()),
            }
        );
        assert!(!Credentials::default().exists());
    }

    #[test]
    fn original_cookie_is_extracted_case_insensitively() {
        assert_eq!(
            original_cookie(&headers(&[("cookie", "ats_token=A")])).as_deref(),
            Some("ats_token=A")
        );
        assert_eq!(original_cookie(&headers(&[("Accept", "json")])), None);
    }

    #[test]
    fn same_resource_ignores_whitespace_and_skips_short_bodies() {
        assert!(same_resource(
            "{\"id\":\"abc\",\"name\":\"X\"}",
            "{ \"id\": \"abc\", \"name\": \"X\" }"
        ));
        let owner = "{\"id\":\"00000000-0000-4000-8000-000000000001\",\"applicants\":[{\"email\":\"a@b.com\"}]}";
        assert!(same_resource(owner, &format!("prefix...{owner}...suffix")));
        assert!(!same_resource(
            "{\"id\":\"abc\",\"data\":1}",
            "{\"error\":\"forbidden\"}"
        ));
        assert!(!same_resource("{}", "{}"));
    }

    #[test]
    fn bogus_cookie_keeps_names_and_replaces_only_values() {
        assert_eq!(
            bogus_cookie("session=abc123; ats_token=eyJhbGc.iJ"),
            "session=reverbogus0; ats_token=reverbogus0"
        );
    }

    const OWNER: &str = "{\"id\":\"00000000-0000-4000-8000-000000000001\",\"applicants\":[{\"email\":\"owner@example.com\"}]}";

    #[test]
    fn idor_confirmed_when_anon_denied_and_cross_tenant_sees_same_resource() {
        let (bola, _) = idor_decision(
            &reply("baseline", 200, OWNER),
            &reply("noauth", 401, "{\"message\":\"Unauthorized\"}"),
            &reply("cross", 200, OWNER),
        );
        assert!(bola);
    }

    #[test]
    fn idor_negative_as_public_exposure_when_anon_sees_same_resource() {
        let (bola, note) = idor_decision(
            &reply("baseline", 200, OWNER),
            &reply("noauth", 200, OWNER),
            &reply("cross", 200, OWNER),
        );
        assert!(!bola);
        let lower = note.to_lowercase();
        assert!(
            lower.contains("public-exposure")
                || lower.contains("broken-auth")
                || lower.contains("info-disclosure")
        );
    }

    #[test]
    fn idor_negative_when_cross_tenant_gets_403_or_different_body() {
        let (bola, _) = idor_decision(
            &reply("baseline", 200, OWNER),
            &reply("noauth", 401, "no"),
            &reply("cross", 403, "{\"message\":\"Forbidden\"}"),
        );
        assert!(!bola);
        let (bola, _) = idor_decision(
            &reply("baseline", 200, OWNER),
            &reply("noauth", 401, "no"),
            &reply("cross", 200, "{\"id\":\"other\",\"applicants\":[]}"),
        );
        assert!(!bola);
    }

    #[test]
    fn idor_inconclusive_when_baseline_is_not_2xx() {
        let (bola, note) = idor_decision(
            &reply("baseline", 404, "not found"),
            &reply("noauth", 401, "no"),
            &reply("cross", 200, OWNER),
        );
        assert!(!bola);
        assert!(note.to_lowercase().contains("baseline"));
    }

    const AUTH_OWNER: &str =
        "{\"id\":\"00000000-0000-4000-8000-000000000001\",\"member\":{\"email\":\"te@test.com\"}}";

    #[test]
    fn noauth_confirmed_when_no_cookie_gets_resource_and_bogus_cookie_denied() {
        let (broken, _) = noauth_decision(
            &reply("baseline", 200, AUTH_OWNER),
            &reply("noauth", 200, AUTH_OWNER),
            &reply("bogus", 401, "{\"message\":\"Unauthorized\"}"),
        );
        assert!(broken);
    }

    #[test]
    fn noauth_negative_as_public_by_design_when_no_and_bogus_cookie_match() {
        let (broken, note) = noauth_decision(
            &reply("baseline", 200, AUTH_OWNER),
            &reply("noauth", 200, AUTH_OWNER),
            &reply("bogus", 200, AUTH_OWNER),
        );
        assert!(!broken);
        assert!(note.to_lowercase().contains("public-by-design"));
    }

    #[test]
    fn noauth_confirmed_when_a_garbage_credential_is_served_and_none_is_denied() {
        // A token API: no header is a 401, and any non-empty token is the owner's data.
        let (broken, note) = noauth_decision(
            &reply("baseline", 200, AUTH_OWNER),
            &reply("noauth", 401, "{\"message\":\"Unauthorized\"}"),
            &reply("bogus", 200, AUTH_OWNER),
        );
        assert!(broken, "{note}");
        assert!(note.to_lowercase().contains("garbage"), "{note}");
    }

    #[test]
    fn noauth_negative_as_properly_protected_when_no_cookie_gets_401() {
        let (broken, _) = noauth_decision(
            &reply("baseline", 200, AUTH_OWNER),
            &reply("noauth", 401, "{\"message\":\"Unauthorized\"}"),
            &reply("bogus", 401, "no"),
        );
        assert!(!broken);
    }

    #[test]
    fn noauth_negative_when_no_cookie_gets_200_but_different_body() {
        let (broken, _) = noauth_decision(
            &reply("baseline", 200, AUTH_OWNER),
            &reply("noauth", 200, "{\"session\":null}"),
            &reply("bogus", 200, "{\"session\":null}"),
        );
        assert!(!broken);
    }

    #[test]
    fn noauth_inconclusive_when_baseline_is_not_2xx() {
        let (broken, note) = noauth_decision(
            &reply("baseline", 500, "err"),
            &reply("noauth", 401, "no"),
            &reply("bogus", 401, "no"),
        );
        assert!(!broken);
        assert!(note.to_lowercase().contains("baseline"));
    }

    const RESOURCE: &str = r#"{"id":7,"owner":"ann","email":"ann@example.test"}"#;

    #[test]
    fn a_control_that_got_no_answer_is_no_denial() {
        let owner = reply("baseline", 200, RESOURCE);
        let served = |label| reply(label, 200, RESOURCE);
        for status in [0, 429, 503] {
            let (broken, note) =
                noauth_decision(&owner, &served("noauth"), &reply("bogus", status, ""));
            assert!(!broken && note.contains("inconclusive"), "{status}: {note}");
            let (broken, _) =
                noauth_decision(&owner, &reply("noauth", status, ""), &served("bogus"));
            assert!(!broken, "{status}");
            let (bola, _) = idor_decision(&owner, &reply("noauth", status, ""), &served("cross"));
            assert!(!bola, "{status}");
            // Nor is it a sign that the site keeps strangers out.
            let silent = |label| reply(label, status, "");
            let (_, note) = noauth_decision(&owner, &silent("noauth"), &silent("bogus"));
            assert!(note.contains("inconclusive"), "{status}: {note}");
            let (_, note) = idor_decision(&owner, &reply("noauth", 401, ""), &silent("cross"));
            assert!(note.contains("inconclusive"), "{status}: {note}");
        }
        // Of the owner's own answer only the head came, so there is nothing to compare with.
        let cut = RawReply {
            silent: true,
            ..reply("baseline", 200, "")
        };
        let other = || reply("other", 200, "{}");
        for (_, note) in [
            noauth_decision(&cut, &other(), &other()),
            idor_decision(&cut, &other(), &other()),
        ] {
            assert!(note.contains("inconclusive"), "{note}");
        }
        // A server that trips over a garbage credential did not serve the resource.
        assert!(noauth_decision(&owner, &served("noauth"), &reply("bogus", 500, "")).0);
    }

    /// The answer of the owner goes on for longer than a check waits. Its start came.
    #[test]
    fn the_start_of_a_long_answer_is_enough_to_compare_with() {
        let cut = RawReply {
            silent: true,
            ..reply("baseline", 200, &RESOURCE[..30])
        };
        let served = |label| reply(label, 200, RESOURCE);
        let denied = |label| reply(label, 401, "");
        assert!(noauth_decision(&cut, &served("noauth"), &denied("bogus")).0);
        assert!(noauth_decision(&cut, &denied("noauth"), &served("bogus")).0);
        assert!(idor_decision(&cut, &denied("noauth"), &served("cross")).0);

        let (_, note) = noauth_decision(&cut, &denied("noauth"), &denied("bogus"));
        assert!(note.contains("authentication is enforced"), "{note}");
        let (_, note) = idor_decision(&cut, &denied("noauth"), &denied("cross"));
        assert!(note.contains("scoped to its owner"), "{note}");
        // The rest of the answer could be what a garbage credential got.
        let other = reply("bogus", 200, "{}");
        let (broken, note) = noauth_decision(&cut, &denied("noauth"), &other);
        assert!(!broken && note.contains("inconclusive"), "{note}");
    }

    /// Decides over a page that answers the call number `call` with `body(call)`.
    fn decided(body: impl Fn(usize) -> String) -> (bool, usize) {
        let calls = std::cell::Cell::new(0);
        let ask = || {
            ["baseline", "noauth", "bogus"].map(|label| {
                let call = calls.replace(calls.get() + 1);
                reply(label, 200, &body(call))
            })
        };
        let verdict = decide(true, ask, noauth_decision);
        (verdict.confirmed, verdict.replies.len())
    }

    #[test]
    fn a_public_page_that_changes_by_itself_is_no_broken_authentication() {
        // The clock of the page moves on between the second and the third call.
        let page =
            |call: usize| format!(r#"{{"time":"08:00:0{}","news":["a","b","c"]}}"#, call / 2);
        assert_eq!(decided(page), (false, 6));
        // A garbage credential that is answered with an empty account is a denial.
        let account = |call: usize| match call % 3 {
            2 => r#"{"id":null,"owner":null,"email":null}"#.to_owned(),
            _ => RESOURCE.to_owned(),
        };
        assert_eq!(decided(account), (true, 6));
        assert_eq!(decided(|_| RESOURCE.to_owned()), (false, 3));
    }
}
