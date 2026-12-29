//! Checks one finding again without a model: the request its machine check started from
//! ([`KeptRequest`]) goes out unchanged with the cookies the browser holds now, and only when
//! it is answered as it was then does the one check run on it.
//!
//! "Not found" while the login had ended or the server was down would be the worst answer.
//! So the unchanged request frames the check: it is sent before it, and once more after a
//! check that found nothing. And a check that did not get an answer to each of its requests
//! has not looked.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rever_core::traffic::{
    Headers, RequestPatch, StoredRequest, TrafficStore, joined_headers, mime_of,
};
use rever_tools_api::tool::{ToolContext, ToolRegistry};
use rever_tools_http::{
    RequestSpec, SendOutcome, replay_spec, send, send_once, sent_on_this_thread, take_held,
    unanswered_on_this_thread,
};
use rever_tools_redteam::kept::{AnswerKind, CHECKS, CheckResult, KeptRequest, asks_to_sign_in};
use serde_json::{Value, json};

use super::probes::{probe_candidate, probe_fired, run_probe};
use super::{CapturedRequest, ScanRun};

const TIMEOUT: Duration = Duration::from_secs(15);
/// The id of the request in the store of the check, which nobody else sees.
const ID: &str = "again";
/// The tab of the scan that sent it then, for the rules of a scan.
const TAB: u64 = 0;

/// Whether a scan of its site could run this check now. `own_yes` is the user's answer to
/// the question a scan of their own site asks.
fn allowed(kept: &KeptRequest, own_yes: bool) -> bool {
    let mut scan = ScanRun::new(&kept.url, 1, "full");
    if own_yes {
        scan.allow_own_site();
    }
    scan.capture
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .tabs
        .insert(TAB);
    let captured = CapturedRequest::from(&StoredRequest {
        url: kept.url.clone(),
        method: kept.method.clone(),
        request_headers: Some(kept.headers.clone()),
        request_post_data: kept.body.clone(),
        tab_id: Some(TAB),
        ..StoredRequest::default()
    });
    scan.checks_at(&format!("{} {}", kept.method, kept.url), &[captured])
}

/// Runs the check of `kept` again and says what came of it. It takes seconds to a minute, so
/// not on the thread of the interface. The caller has set the scope to the site of `kept`,
/// as for a scan of it. `app` lends its browser for the cookies, and its traffic stays as it is.
pub(crate) fn check_again(
    kept: &KeptRequest,
    own_yes: bool,
    app: &ToolContext,
    registry: fn() -> ToolRegistry,
) -> CheckResult {
    let known = CHECKS.contains(&kept.tool.as_str());
    let Some(tool) = registry().find(&kept.tool).filter(|_| known) else {
        return CheckResult::NotAllowed;
    };
    if kept.needs_scan.is_some() || !allowed(kept, own_yes) {
        return CheckResult::NotAllowed;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let Ok(runtime) = runtime else {
        return CheckResult::Unclear;
    };
    let cookie = runtime.block_on(cookies(app, &kept.url));
    if kept.signed_in && cookie.is_empty() {
        return CheckResult::SignedOut;
    }
    let unchanged = || runtime.block_on(send_unchanged(kept, &cookie));
    let answer = match unchanged() {
        Ok(answer) => answer,
        Err(why) => return why,
    };
    let mut store = TrafficStore::default();
    store.upsert(row(ID, &spec_of(kept, &cookie), &answer), 1);
    for (at, read) in (2..).zip(reads_of(kept, &cookie)) {
        let answer = runtime.block_on(send(&read, TIMEOUT));
        if !answer.answered() || !(200..300).contains(&answer.status) {
            // The check would not see what the call does.
            return CheckResult::Unclear;
        }
        store.upsert(row(&format!("read-{at}"), &read, &answer), at);
    }
    let context = Arc::new(ToolContext::new(
        Arc::new(Mutex::new(store)),
        app.browser.clone(),
        app.data_dir.clone(),
    ));
    let mut args = json!({ "requestId": ID });
    if let Some(param) = &kept.param {
        args["param"] = json!(param);
    }
    let (sent, unanswered) = (sent_on_this_thread(), unanswered_on_this_thread());
    let result = run_probe(&tool, &context, args);
    let looked = sent_on_this_thread() > sent && unanswered_on_this_thread() == unanswered;
    let found = result.map_or(Verdict::Unclear, |result| verdict(kept, &result, looked));
    if found == Verdict::Fired {
        return CheckResult::StillThere;
    }
    // The server may have gone, the login may have ended and the coupon may be used up since
    // the first one.
    match unchanged() {
        Ok(_) if found == Verdict::Candidate => CheckResult::SameSign,
        Ok(_) if found == Verdict::Nothing => CheckResult::NotFound,
        Ok(_) => CheckResult::Unclear,
        Err(why) => why,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Fired,
    /// The sign that the scan had found, which proved nothing then either.
    Candidate,
    Nothing,
    Unclear,
}

/// What the check says in its `result`. `looked` is whether it sent something and each of its
/// requests was answered.
fn verdict(kept: &KeptRequest, result: &str, looked: bool) -> Verdict {
    if probe_fired(result) == Some(true) {
        return Verdict::Fired;
    }
    let Ok(parsed @ Value::Object(_)) = serde_json::from_str::<Value>(result) else {
        // A text says why the check could not look.
        return Verdict::Unclear;
    };
    let candidate = probe_candidate(result);
    let active = &parsed["active"];
    let nothing = match kept.tool.as_str() {
        // Three equal answers are also what a page gives to a browser that is signed out.
        "noauth_probe" => !candidate && refuses_strangers(&parsed["results"]),
        // Without a token in the request it is still called a candidate, but the call that
        // proved it is refused now.
        "csrf_probe" if active["sent"] == true => {
            let status = active["status"].as_u64().unwrap_or_default();
            !candidate || (400..429).contains(&status)
        }
        // The signs that it goes on to report are other findings.
        "graphql_probe" if kept.hit => active
            .as_array()
            .is_some_and(|sent| sent.iter().any(|one| one["introspectionEnabled"] == false)),
        _ => !candidate,
    };
    if nothing && looked && settled(&parsed) {
        Verdict::Nothing
    } else if candidate && !kept.hit {
        Verdict::Candidate
    } else {
        Verdict::Unclear
    }
}

/// Whether noauth_probe was refused without a login and with a wrong one, while the owner
/// got the page.
fn refuses_strangers(replies: &Value) -> bool {
    replies.as_array().is_some_and(|replies| {
        replies.iter().all(|reply| {
            let status = reply["status"].as_u64().unwrap_or_default();
            let expected = if reply["label"] == "baseline" {
                200..=299
            } else {
                300..=404
            };
            expected.contains(&status)
        })
    })
}

/// Whether the check sent all that it wanted to send, and has no sign left in a part of
/// its result.
fn settled(result: &Value) -> bool {
    match result {
        Value::Object(fields) => {
            let is = |name: &str, value: bool| fields.get(name) == Some(&Value::Bool(value));
            let held_back = is("sent", false) && !is("attempted", false);
            !held_back && !is("candidate", true) && fields.values().all(settled)
        }
        Value::Array(items) => items.iter().all(settled),
        _ => true,
    }
}

/// The `Cookie` header the browser would send to `url` now.
async fn cookies(app: &ToolContext, url: &str) -> String {
    let held = app.browser.cookies(url).await.unwrap_or_default();
    let pairs = held
        .iter()
        .map(|cookie| format!("{}={}", cookie.name, cookie.value));
    pairs.collect::<Vec<_>>().join("; ")
}

fn with_cookie(headers: &Headers, cookie: &str) -> Headers {
    let mut headers = headers.clone();
    if !cookie.is_empty() {
        headers.insert("cookie".to_owned(), cookie.to_owned());
    }
    headers
}

fn spec_of(kept: &KeptRequest, cookie: &str) -> RequestSpec {
    replay_spec(
        kept.url.clone(),
        &kept.method,
        with_cookie(&kept.headers, cookie),
        kept.body.clone(),
    )
}

/// The addresses the race check looks at for the effect of the call.
fn reads_of(kept: &KeptRequest, cookie: &str) -> Vec<RequestSpec> {
    let Ok(base) = url::Url::parse(&kept.url) else {
        return Vec::new();
    };
    // Only on the site itself, whatever the findings file says.
    let urls = kept.reads.iter().filter_map(|path| base.join(path).ok());
    urls.filter(|url| url.origin() == base.origin())
        .map(|url| {
            let mut headers = with_cookie(&kept.headers, cookie);
            headers.shift_remove("content-type");
            replay_spec(url.into(), "GET", headers, None)
        })
        .collect()
}

/// Sends the kept request as it was. `Err` says why its answer is not the one of then. It
/// follows no redirect: most checks do not, and would look at a page that has moved.
async fn send_unchanged(kept: &KeptRequest, cookie: &str) -> Result<SendOutcome, CheckResult> {
    take_held();
    let answer = send_once(&spec_of(kept, cookie), TIMEOUT).await;
    if !answer.answered() {
        return Err(match take_held() {
            Some(_) => CheckResult::NotAllowed,
            None => CheckResult::Down,
        });
    }
    let (status, location) = (answer.status, answer.header("location"));
    let headers = joined_headers(answer.headers.iter().cloned());
    let now = AnswerKind::of(status, &mime_of(&headers), location, &answer.body);
    if Some(status) == kept.status && now.fits(&kept.answer) {
        return Ok(answer);
    }
    Err(
        if kept.signed_in && asks_to_sign_in(status, location, &answer.body) {
            CheckResult::SignedOut
        } else if [401, 403].contains(&status) {
            CheckResult::Refused
        } else if status >= 500 {
            CheckResult::Down
        } else if [404, 410].contains(&status) || (300..400).contains(&status) {
            CheckResult::Moved
        } else {
            CheckResult::OtherAnswer
        },
    )
}

/// A sent request and its answer as the capture would have it.
fn row(id: &str, spec: &RequestSpec, answer: &SendOutcome) -> RequestPatch {
    let headers = joined_headers(answer.headers.iter().cloned());
    RequestPatch {
        request_id: id.to_owned(),
        url: Some(spec.url.clone()),
        method: Some(spec.method.clone()),
        request_headers: Some(spec.headers.clone()),
        request_post_data: spec.body.clone(),
        status: Some(answer.status),
        mime_type: Some(mime_of(&headers)),
        response_headers: Some(headers),
        response_body: Some(answer.body.clone()),
        ..RequestPatch::default()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};

    use rever_tools_api::tool::{BoxFuture, Browser, Cookie, NoBrowser};
    use rever_tools_redteam::kept::{MAX_ANSWER, NeedsScan};

    use super::super::probes::{Probe, ProbePlan, run_probes};
    use super::super::{Phase, own_hosts_for_test};
    use super::*;

    /// How the site of the test behaves now.
    #[derive(Clone, Default)]
    struct State {
        repaired: bool,
        /// Its sessions ended: a 401, or with `login_page` a 200 that is the page to sign in.
        signed_out: bool,
        login_page: bool,
        moved: bool,
        /// `/api/me` sends its reader to the new address of the same site.
        redirects: bool,
        /// A guard closes the connection of what looks like an attack.
        guarded: bool,
        /// Refuses everybody, signed in or not.
        forbids: bool,
        /// How many times the coupon can be used.
        coupons: usize,
        /// After so many calls it closes the connection, or ends the session.
        dies_after: Option<usize>,
        ends_after: Option<usize>,
        calls: Vec<String>,
    }

    /// A site on a loopback port with one signed-in user. While it is weak it lets every
    /// other site read its answers and send its forms.
    struct Site {
        port: u16,
        state: Arc<Mutex<State>>,
    }

    impl Site {
        fn new() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let state: Arc<Mutex<State>> = Arc::default();
            let shared = state.clone();
            std::thread::spawn(move || {
                for socket in listener.incoming().flatten() {
                    let shared = shared.clone();
                    std::thread::spawn(move || serve(socket, port, &shared));
                }
            });
            Self { port, state }
        }

        fn set(&self, change: impl FnOnce(&mut State)) {
            let mut state = self.state.lock().unwrap();
            state.calls.clear();
            change(&mut state);
        }

        fn calls(&self) -> usize {
            self.state.lock().unwrap().calls.len()
        }

        fn request(&self, method: &str, path: &str, body: Option<&str>) -> RequestSpec {
            let origin = format!("http://127.0.0.1:{}", self.port);
            let mut headers = Headers::default();
            headers.insert("Cookie".to_owned(), "sid=1".to_owned());
            if body.is_some() {
                let form = "application/x-www-form-urlencoded";
                headers.insert("Content-Type".to_owned(), form.to_owned());
                headers.insert("Origin".to_owned(), origin.clone());
            }
            RequestSpec {
                url: format!("{origin}{path}"),
                method: method.to_owned(),
                headers,
                body: body.map(str::to_owned),
                binary_body: None,
            }
        }
    }

    fn serve(mut socket: TcpStream, port: u16, state: &Mutex<State>) {
        let mut request = [0u8; 8192];
        let mut read = 0;
        // With its body: a socket that closes with something unread resets the connection.
        let text = loop {
            let text = String::from_utf8_lossy(&request[..read]).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .to_ascii_lowercase()
                    .split_once("content-length: ")
                    .and_then(|(_, rest)| rest.lines().next()?.parse::<usize>().ok());
                if body.len() >= length.unwrap_or(0) {
                    break text;
                }
            }
            match socket.read(&mut request[read..]) {
                Ok(0) | Err(_) => return,
                Ok(more) => read += more,
            }
        };
        let header = |name: &str| {
            text.lines()
                .filter_map(|line| line.split_once(": "))
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.to_owned())
        };
        let line = text.lines().next().unwrap_or_default().to_owned();
        let mut state = state.lock().unwrap();
        state.calls.push(line.clone());
        let calls = state.calls.len();
        if state.dies_after.is_some_and(|after| calls > after) {
            return;
        }
        if state.guarded && line.contains("evil") {
            return;
        }
        let out = state.signed_out || state.ends_after.is_some_and(|after| calls > after);
        let cookies = header("cookie").unwrap_or_default();
        let session = cookies.contains("sid=");
        let signed_in = !out && cookies.split("; ").any(|cookie| cookie == "sid=1");
        let foreign =
            header("origin").filter(|origin| *origin != format!("http://127.0.0.1:{port}"));
        let mut more = String::new();
        let user = r#"{"user":"kim","id":7,"mails":["one","two"]}"#;
        let long;
        let user = if line.contains(" /api/long ") {
            long = format!(r#"{{"text":"{}"}}"#, "a".repeat(MAX_ANSWER - 11));
            long.as_str()
        } else if line.contains(" /api/flag ") {
            "false"
        } else {
            user
        };
        let (status, kind, body) = if state.moved {
            (404, "application/json", r#"{"error":"no such page"}"#)
        } else if state.forbids {
            (403, "application/json", r#"{"error":"not you"}"#)
        } else if state.redirects && line.contains(" /api/me ") {
            more = "Location: /api/v2/me\r\n".to_owned();
            (302, "application/json", "")
        } else if line.contains(" /open ") && !state.repaired && !session {
            // It looks at a session, and lets in who has none.
            (200, "application/json", user)
        } else if !signed_in && line.contains(" /api/flag ") {
            (200, "application/json", r#"{"error":"sign in"}"#)
        } else if !signed_in && state.login_page {
            let page = "<title>Sign in</title><form><input type=password></form>";
            (200, "text/html", page)
        } else if !signed_in {
            (401, "application/json", r#"{"error":"sign in"}"#)
        } else if line.contains("/coupon/redeem") {
            if state.coupons == 0 {
                (409, "application/json", r#"{"error":"used"}"#)
            } else {
                state.coupons -= 1;
                (200, "application/json", r#"{"ok":true}"#)
            }
        } else if foreign.is_some() && state.repaired && line.starts_with("POST") {
            (403, "application/json", r#"{"error":"other site"}"#)
        } else {
            if let Some(origin) = foreign.filter(|_| !state.repaired) {
                more = format!(
                    "Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n"
                );
            }
            if let Some((_, to)) = line.split_once("/go?next=") {
                let to = to.split(' ').next().unwrap_or_default().replace("%2F", "/");
                let to = to.replace("%3A", ":");
                let to = if state.repaired { "/home" } else { to.as_str() };
                more += &format!("Location: {to}\r\n");
                (302, "text/html", "")
            } else {
                (200, "application/json", user)
            }
        };
        drop(state);
        let _ = write!(
            socket,
            "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\n{more}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
    }

    /// The cookie of the browser: the value of `sid`, or another one as `name=value`.
    struct Jar(Mutex<Option<&'static str>>);

    impl Browser for Jar {
        fn cookies<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<Vec<Cookie>, String>> {
            let held = self.0.lock().unwrap().map(|value| {
                let (name, value) = value.split_once('=').unwrap_or(("sid", value));
                Cookie {
                    name: name.to_owned(),
                    value: value.to_owned(),
                    ..Cookie::default()
                }
            });
            Box::pin(async move { Ok(held.into_iter().collect()) })
        }
    }

    fn app(sid: Option<&'static str>) -> ToolContext {
        ToolContext::new(
            Arc::default(),
            Arc::new(Jar(Mutex::new(sid))),
            std::env::temp_dir(),
        )
    }

    fn registry() -> ToolRegistry {
        let mut registry = ToolRegistry::default();
        rever_tools_probe::register(&mut registry);
        registry
    }

    /// What the finding of a scan keeps that captured `spec` and ran the check on it.
    fn found(tool: &'static str, check: &'static str, spec: &RequestSpec) -> KeptRequest {
        found_in(tool, check, None, spec)
    }

    fn found_in(
        tool: &'static str,
        check: &'static str,
        param: Option<&str>,
        spec: &RequestSpec,
    ) -> KeptRequest {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let answer = runtime.block_on(send_once(spec, TIMEOUT));
        let mut store = TrafficStore::default();
        store.upsert(row("r1", spec, &answer), 1);
        let context = Arc::new(ToolContext::new(
            Arc::new(Mutex::new(store)),
            Arc::new(NoBrowser),
            std::env::temp_dir(),
        ));
        let endpoint = format!("{} {}", spec.method, spec.url);
        let probes = [Probe {
            endpoint: endpoint.clone(),
            tool,
            args: match param {
                Some(param) => json!({ "requestId": "r1", "param": param }),
                None => json!({ "requestId": "r1" }),
            },
            check,
            severity: "medium",
        }];
        let mut scan = ScanRun::new(&spec.url, 1, "full");
        scan.phase = Phase::Probing;
        scan.probe_plan = vec![ProbePlan {
            endpoint,
            indices: vec![0],
            judged: false,
        }];
        scan.probe_checks = vec![check];
        scan.probe_params = vec![param.map(str::to_owned)];
        scan.keep_requests(&probes, &context.traffic.lock().unwrap());
        let outcomes = run_probes(
            &probes,
            &context,
            registry,
            &Arc::default(),
            None,
            |_, _, _| (),
        );
        // A burst that nothing speaks against is no finding any more, and there are old ones.
        let result = outcomes[0].as_ref().ok().filter(|_| check == "race");
        let old = result
            .and_then(|result| scan.kept_request(0, probe_fired(result) == Some(true), result));
        // The store may have dropped the row by the time the outcomes come.
        context.traffic.lock().unwrap().clear();
        scan.set_probe_outcomes(outcomes.clone());
        assert!(scan.probe_sources.is_empty());
        let found = scan.pending_machine_findings.pop();
        let kept = found.and_then(|found| found.request).or(old);
        kept.unwrap_or_else(|| panic!("{outcomes:?}"))
    }

    fn cors_finding(site: &Site) -> KeptRequest {
        let kept = found("cors_probe", "cors", &site.request("GET", "/api/me", None));
        assert!(kept.hit && kept.signed_in && kept.needs_scan.is_none());
        kept
    }

    fn again(kept: &KeptRequest, sid: Option<&'static str>) -> CheckResult {
        check_again(kept, false, &app(sid), registry)
    }

    #[test]
    fn a_weakness_is_there_until_it_is_repaired() {
        let _serial = crate::intercept::fence_serial();
        let site = Site::new();
        let kept = cors_finding(&site);
        assert_eq!(again(&kept, Some("1")), CheckResult::StillThere);
        site.set(|state| state.repaired = true);
        let browser = app(Some("1"));
        let result = check_again(&kept, false, &browser, registry);
        assert_eq!(result, CheckResult::NotFound);
        // The check has a store of its own.
        assert!(browser.traffic.lock().unwrap().is_empty());
    }

    #[test]
    fn a_login_that_ended_is_never_not_found() {
        let _serial = crate::intercept::fence_serial();
        let site = Site::new();
        let kept = cors_finding(&site);
        // The weakness is still there or is repaired: nobody can tell from outside.
        for repaired in [false, true] {
            for login_page in [false, true] {
                site.set(|state| {
                    *state = State {
                        repaired,
                        login_page,
                        signed_out: true,
                        ..State::default()
                    }
                });
                assert_eq!(again(&kept, Some("1")), CheckResult::SignedOut);
                // Only the unchanged request went out.
                assert_eq!(site.calls(), 1);
            }
            site.set(|state| state.signed_out = false);
            // Another session in the browser, and none.
            assert_eq!(again(&kept, Some("2")), CheckResult::SignedOut);
            site.set(|_| ());
            assert_eq!(again(&kept, None), CheckResult::SignedOut);
            assert_eq!(site.calls(), 0);
        }
    }

    /// Its answer is a bare `false`, and a 200 with an error to somebody signed out.
    #[test]
    fn a_login_that_ended_is_noticed_by_a_bare_answer_too() {
        let _serial = crate::intercept::fence_serial();
        let site = Site::new();
        let kept = found(
            "cors_probe",
            "cors",
            &site.request("GET", "/api/flag", None),
        );
        assert_eq!(again(&kept, Some("1")), CheckResult::StillThere);
        site.set(|state| (state.repaired, state.signed_out) = (true, true));
        assert_eq!(again(&kept, Some("1")), CheckResult::OtherAnswer);
        site.set(|state| state.signed_out = false);
        assert_eq!(again(&kept, Some("1")), CheckResult::NotFound);
    }

    /// The send path reads as much of an answer as a kept one may have.
    #[test]
    fn the_longest_answer_that_is_kept_can_be_checked() {
        let _serial = crate::intercept::fence_serial();
        let site = Site::new();
        let kept = found(
            "cors_probe",
            "cors",
            &site.request("GET", "/api/long", None),
        );
        assert_eq!(kept.needs_scan, None);
        assert_eq!(again(&kept, Some("1")), CheckResult::StillThere);
        site.set(|state| state.repaired = true);
        assert_eq!(again(&kept, Some("1")), CheckResult::NotFound);
    }

    #[test]
    fn a_server_that_is_down_is_never_not_found() {
        let _serial = crate::intercept::fence_serial();
        let site = Site::new();
        let mut kept = cors_finding(&site);
        site.set(|state| state.dies_after = Some(0));
        assert_eq!(again(&kept, Some("1")), CheckResult::Down);
        site.set(|state| {
            state.dies_after = None;
            state.moved = true;
        });
        assert_eq!(again(&kept, Some("1")), CheckResult::Moved);
        // Nobody listens there any more.
        let gone = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = gone.local_addr().unwrap().port();
        drop(gone);
        kept.url = format!("http://127.0.0.1:{port}/api/me");
        assert_eq!(again(&kept, Some("1")), CheckResult::Down);
    }

    #[test]
    fn a_page_that_moved_or_is_forbidden_is_never_not_found() {
        let _serial = crate::intercept::fence_serial();
        let site = Site::new();
        let kept = cors_finding(&site);
        for repaired in [false, true] {
            site.set(|state| {
                *state = State {
                    repaired,
                    redirects: true,
                    ..State::default()
                }
            });
            assert_eq!(again(&kept, Some("1")), CheckResult::Moved);
            site.set(|state| {
                *state = State {
                    repaired,
                    forbids: true,
                    ..State::default()
                }
            });
            assert_eq!(again(&kept, Some("1")), CheckResult::Refused);
            assert_eq!(site.calls(), 1);
        }
    }

    /// The page answers who has no session, and so a browser that is signed out as well:
    /// all three answers of the check are the same then.
    #[test]
    fn a_page_without_a_login_is_not_repaired_because_the_browser_signed_out() {
        let _serial = crate::intercept::fence_serial();
        let site = Site::new();
        let open = site.request("GET", "/open", None);
        let kept = found("noauth_probe", "broken_auth", &open);
        assert!(kept.hit && kept.signed_in);
        assert_eq!(again(&kept, Some("1")), CheckResult::StillThere);
        assert_eq!(again(&kept, Some("theme=dark")), CheckResult::Unclear);
        site.set(|state| state.repaired = true);
        assert_eq!(again(&kept, Some("theme=dark")), CheckResult::SignedOut);
        assert_eq!(again(&kept, Some("1")), CheckResult::NotFound);
    }

    /// This check says nothing of a request that was not answered.
    #[test]
    fn an_attack_that_got_no_answer_is_never_not_found() {
        let _serial = crate::intercept::fence_serial();
        let site = Site::new();
        let go = site.request("GET", "/go?next=/home", None);
        let kept = found_in("open_redirect_probe", "open_redirect", Some("next"), &go);
        assert!(kept.hit && kept.param.as_deref() == Some("next"));
        assert_eq!(again(&kept, Some("1")), CheckResult::StillThere);
        site.set(|state| state.guarded = true);
        assert_eq!(again(&kept, Some("1")), CheckResult::Unclear);
        site.set(|state| (state.guarded, state.repaired) = (false, true));
        assert_eq!(again(&kept, Some("1")), CheckResult::NotFound);
    }

    #[test]
    fn what_happens_while_the_check_runs_is_noticed() {
        let _serial = crate::intercept::fence_serial();
        let site = Site::new();
        let kept = cors_finding(&site);
        for calls in [1, 2] {
            site.set(|state| {
                *state = State {
                    repaired: true,
                    dies_after: Some(calls),
                    ..State::default()
                }
            });
            assert_eq!(again(&kept, Some("1")), CheckResult::Down, "{calls}");
            site.set(|state| {
                *state = State {
                    repaired: true,
                    ends_after: Some(calls),
                    ..State::default()
                }
            });
            assert_eq!(again(&kept, Some("1")), CheckResult::SignedOut, "{calls}");
        }
    }

    #[test]
    fn the_row_of_an_answer_keeps_each_cookie_it_sets() {
        let line = |value: &str| ("set-cookie".to_owned(), value.to_owned());
        let answer = SendOutcome {
            headers: vec![line("sid=1; SameSite=Strict"), line("theme=dark")],
            ..SendOutcome::default()
        };
        let headers = row(ID, &RequestSpec::default(), &answer).response_headers;
        assert_eq!(
            headers.unwrap()["set-cookie"],
            "sid=1; SameSite=Strict\ntheme=dark"
        );
    }

    #[test]
    fn a_form_that_refuses_other_sites_now_is_repaired() {
        let _serial = crate::intercept::fence_serial();
        let site = Site::new();
        let form = site.request("POST", "/account/update", Some("name=a"));
        let kept = found("csrf_probe", "csrf", &form);
        assert!(kept.hit && kept.writes());
        assert_eq!(again(&kept, Some("1")), CheckResult::StillThere);
        site.set(|state| state.repaired = true);
        assert_eq!(again(&kept, Some("1")), CheckResult::NotFound);
    }

    #[test]
    fn a_race_on_a_coupon_shows_the_same_sign_or_says_nothing_when_it_is_used_up() {
        let _serial = crate::intercept::fence_serial();
        let site = Site::new();
        site.set(|state| state.coupons = 100);
        let redeem = site.request("POST", "/coupon/redeem", Some("code=a"));
        let mut kept = found("race_probe", "race", &redeem);
        assert!(!kept.hit && kept.writes());
        // Many calls went through at once, which is a sign and no proof, then and now.
        site.set(|state| state.coupons = 100);
        assert_eq!(again(&kept, Some("1")), CheckResult::SameSign);
        for hit in [false, true] {
            kept.hit = hit;
            for coupons in [0, 1] {
                site.set(|state| state.coupons = coupons);
                assert_eq!(again(&kept, Some("1")), CheckResult::OtherAnswer);
            }
        }
    }

    #[test]
    fn a_check_goes_only_where_a_scan_may_go() {
        let _own = own_hosts_for_test(&["notes.own-site.test"]);
        let kept = |method: &str, url: &str| KeptRequest {
            tool: "cors_probe".to_owned(),
            method: method.to_owned(),
            url: url.to_owned(),
            status: Some(200),
            ..KeptRequest::default()
        };
        let own = "https://notes.own-site.test/api/notes?q=a";
        assert!(!allowed(&kept("GET", own), false) && allowed(&kept("GET", own), true));
        for (method, url) in [
            ("DELETE", "https://notes.own-site.test/api/notes/1"),
            ("GET", "https://notes.own-site.test/logout"),
            ("GET", "https://other.own-site.test/api/notes?q=a"),
            ("GET", "https://example.com/api/notes?q=a"),
            ("GET", "file:///etc/hosts"),
            ("GET", ""),
        ] {
            assert!(!allowed(&kept(method, url), true), "{method} {url}");
        }
        assert!(allowed(&kept("GET", "http://localhost:3000/a?q=a"), false));
        // Without the yes nothing goes out, and so for a request that takes a scan.
        assert_eq!(again(&kept("GET", own), None), CheckResult::NotAllowed);
    }

    #[test]
    fn a_findings_file_cannot_start_any_other_tool() {
        let _serial = crate::intercept::fence_serial();
        let site = Site::new();
        let kept = cors_finding(&site);
        site.set(|_| ());
        for tool in [
            "idor_probe",
            "path_write_probe",
            "repeater_send",
            "evaluate",
            "",
        ] {
            let other = KeptRequest {
                tool: tool.to_owned(),
                ..kept.clone()
            };
            assert_eq!(again(&other, Some("1")), CheckResult::NotAllowed, "{tool}");
        }
        let private = KeptRequest {
            needs_scan: Some(NeedsScan::Private),
            ..kept
        };
        assert_eq!(again(&private, Some("1")), CheckResult::NotAllowed);
        assert_eq!(site.calls(), 0);
    }

    #[test]
    fn a_request_without_an_answer_settles_nothing() {
        let kept = KeptRequest {
            hit: true,
            ..KeptRequest::default()
        };
        let says = |result: &str| verdict(&kept, result, true);
        let quiet = [
            r#"{"vulnerable":false,"active":{"sent":true,"status":200}}"#,
            r#"{"vulnerable":false,"active":{"attempted":false,"sent":false}}"#,
            r#"{"sqli":false,"results":[{"status":200},{"status":500}]}"#,
        ];
        for result in quiet {
            assert_eq!(says(result), Verdict::Nothing, "{result}");
            assert_eq!(verdict(&kept, result, false), Verdict::Unclear, "{result}");
        }
        let unclear = [
            r#"{"vulnerable":false,"active":{"sent":false}}"#,
            r#"{"vulnerable":false,"active":[{"candidate":true}]}"#,
            // Proven then, and only a sign now.
            r#"{"vulnerable":false,"findings":[{"status":"candidate"}]}"#,
            "no JWT found in the captured request",
        ];
        for result in unclear {
            assert_eq!(says(result), Verdict::Unclear, "{result}");
        }
    }

    #[test]
    fn a_sign_that_stays_does_not_hide_that_the_proof_is_gone() {
        let kept = |tool: &str, hit| KeptRequest {
            tool: tool.to_owned(),
            hit,
            ..KeptRequest::default()
        };
        let graphql = |enabled: bool| {
            json!({
                "vulnerable": enabled,
                "active": [{ "sent": true, "introspectionEnabled": enabled }, { "sent": true }],
                "findings": [{ "tag": "graphql_batching", "status": "candidate" }],
            })
            .to_string()
        };
        let csrf = |status: u16| {
            json!({
                "vulnerable": false,
                "active": { "sent": true, "status": status },
                "findings": [{ "status": "candidate" }],
            })
            .to_string()
        };
        let noauth = |refused: u16| {
            let reply = |label: &str, status: u16| json!({ "label": label, "status": status });
            let replies = [
                reply("baseline", 200),
                reply("noauth", refused),
                reply("bogus", refused),
            ];
            json!({ "brokenAuth": false, "results": replies }).to_string()
        };
        for (tool, hit, result, said) in [
            ("graphql_probe", true, graphql(true), Verdict::Fired),
            ("graphql_probe", true, graphql(false), Verdict::Nothing),
            ("graphql_probe", false, graphql(false), Verdict::Candidate),
            ("csrf_probe", true, csrf(403), Verdict::Nothing),
            ("csrf_probe", false, csrf(403), Verdict::Nothing),
            ("csrf_probe", true, csrf(200), Verdict::Unclear),
            ("csrf_probe", false, csrf(200), Verdict::Candidate),
            ("noauth_probe", true, noauth(401), Verdict::Nothing),
            ("noauth_probe", true, noauth(302), Verdict::Nothing),
            ("noauth_probe", true, noauth(200), Verdict::Unclear),
            ("noauth_probe", true, noauth(500), Verdict::Unclear),
        ] {
            let now = verdict(&kept(tool, hit), &result, true);
            assert_eq!(now, said, "{tool} {hit} {result}");
        }
    }

    #[test]
    fn a_race_check_reads_only_on_its_own_site() {
        let kept = KeptRequest {
            url: "http://localhost:3000/pay".to_owned(),
            reads: ["/wallet", "//evil.test/x", "http://evil.test/"]
                .map(str::to_owned)
                .to_vec(),
            ..KeptRequest::default()
        };
        let urls: Vec<String> = reads_of(&kept, "")
            .into_iter()
            .map(|read| read.url)
            .collect();
        assert_eq!(urls, ["http://localhost:3000/wallet"]);
    }
}
