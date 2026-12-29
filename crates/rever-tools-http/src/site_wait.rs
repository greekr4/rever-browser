//! The pause of a scan ([`SitePause`]) for the threads of its checks: what they send waits for its
//! end, and what comes back can begin one. Every other thread sends as it always did.

use std::cell::RefCell;
use std::sync::Arc;
use std::time::Instant;

use rever_scope::site_pause::{Answer, STEP, SitePause, now_ms};

use crate::raw_http::parse_raw_response;
use crate::send::{SendOutcome, not_stopped};

thread_local! {
    static PAUSE: RefCell<Option<Arc<SitePause>>> = const { RefCell::new(None) };
}

/// Lets what this thread sends wait while `pause` is on. It holds for as long as the thread
/// lives.
pub fn pause_on(pause: Arc<SitePause>) {
    PAUSE.set(Some(pause));
}

fn pause() -> Option<Arc<SitePause>> {
    PAUSE.with_borrow(Clone::clone)
}

/// Waits until the site takes requests again, or until this thread is told to stop.
pub(crate) async fn wait() {
    let Some(pause) = pause() else { return };
    while pause.is_on() && not_stopped().is_ok() {
        tokio::time::sleep(pause.left().min(STEP)).await;
    }
}

/// [`wait`] for what goes out on a raw socket. A check that takes the time of
/// [`crate::send_raw_until_headers`] calls it before its clock starts: that one never waits.
pub fn wait_for_site() {
    if let Some(pause) = pause() {
        pause.wait(|| not_stopped().is_err());
    }
}

/// While it lives nothing of this thread waits, and no answer begins a pause.
pub struct Measured(Option<Arc<SitePause>>);

/// Waits for the end of a pause and lets no other one into what a check measures after it.
pub async fn measured() -> Measured {
    wait().await;
    Measured(PAUSE.take())
}

impl Drop for Measured {
    fn drop(&mut self) {
        if let Some(pause) = self.0.take() {
            PAUSE.set(Some(pause));
        }
    }
}

/// Tells `pause` what came back for a request that just ended.
pub fn tell(pause: &SitePause, outcome: &SendOutcome) {
    pause.answered(Answer {
        url: &outcome.url,
        sent_ms: now_ms().saturating_sub(outcome.elapsed_ms),
        status: outcome.status,
        retry_after: retry_after(&outcome.headers),
        is_page: false,
    });
}

/// [`tell`] for the pause of this thread.
pub(crate) fn heard(outcome: &SendOutcome) {
    if let Some(pause) = pause() {
        tell(&pause, outcome);
    }
}

/// [`heard`] for the start of a raw reply, to a request that left after `started`.
pub(crate) fn heard_raw(host: &str, port: u16, tls: bool, started: Instant, reply: &[u8]) {
    let Some(pause) = pause() else { return };
    let answer = parse_raw_response(reply);
    let scheme = if tls { "https" } else { "http" };
    pause.answered(Answer {
        url: &format!("{scheme}://{host}:{port}/"),
        sent_ms: now_ms().saturating_sub(started.elapsed().as_millis() as u64),
        status: answer.status,
        retry_after: retry_after(&answer.headers),
        is_page: false,
    });
}

/// Whether an answer only says that the site gets too many requests. A check has nothing to
/// compare it with. The names of `headers` are in lower case.
pub fn turned_away(status: u16, headers: &[(String, String)]) -> bool {
    status == 429 || status == 503 && retry_after(headers).is_some()
}

/// The names are in lower case.
fn retry_after(headers: &[(String, String)]) -> Option<&str> {
    let told = headers.iter().find(|(name, _)| name == "retry-after");
    told.map(|(_, value)| value.as_str())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use super::*;
    use crate::fuzz::burst_parallel;
    use crate::raw_http::{send_raw_over_socket, send_raw_until_headers};
    use crate::request_spec::RequestSpec;
    use crate::send::tests::serial;
    use crate::send::{STOPPED, send, stop_on};

    const LIMIT: Duration = Duration::from_secs(5);
    const RAW: &[u8] = b"GET /raw HTTP/1.1\r\nHost: a\r\n\r\n";
    const BUSY: &str = "429 Too Many Requests\r\nRetry-After: 1";

    /// A site that gives one of `answers` to each request and then a 200. When each came.
    fn site(answers: &[&'static str]) -> (u16, Arc<Mutex<Vec<Instant>>>) {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let came = Arc::new(Mutex::new(Vec::new()));
        let (heard, answers) = (came.clone(), answers.to_vec());
        std::thread::spawn(move || {
            let mut answers = answers.into_iter();
            for mut socket in server.incoming().flatten() {
                heard.lock().unwrap().push(Instant::now());
                let _ = socket.read(&mut [0; 4096]);
                let head = answers.next().unwrap_or("200 OK");
                let _ = write!(
                    socket,
                    "HTTP/1.1 {head}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
        });
        (port, came)
    }

    /// Runs `work` on a thread of its own, as each check has one: what it waits for holds for as
    /// long as the thread lives.
    fn on_a_thread<T: Send + 'static>(
        work: impl FnOnce(tokio::runtime::Runtime) -> T + Send + 'static,
    ) -> T {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        std::thread::spawn(move || work(runtime)).join().unwrap()
    }

    fn to(port: u16, method: &str) -> RequestSpec {
        RequestSpec {
            url: format!("http://127.0.0.1:{port}/a"),
            method: method.to_owned(),
            ..RequestSpec::default()
        }
    }

    fn pause_of(port: u16) -> Arc<SitePause> {
        Arc::new(SitePause::new(&format!("http://127.0.0.1:{port}/")))
    }

    /// Lets `pause` last for `secs`.
    fn begin(pause: &SitePause, port: u16, secs: &str) {
        pause.answered(Answer {
            url: &format!("http://127.0.0.1:{port}/"),
            sent_ms: now_ms(),
            status: 429,
            retry_after: Some(secs),
            is_page: false,
        });
        assert!(pause.is_on());
    }

    #[test]
    fn what_a_check_sends_waits_until_the_site_takes_requests_again() {
        let _serial = serial();
        let (port, came) = site(&[BUSY, "200 OK", BUSY, "200 OK", BUSY]);
        let pause = pause_of(port);
        let own = pause.clone();
        let statuses = on_a_thread(move |runtime| {
            pause_on(own);
            let sent = |method| runtime.block_on(send(&to(port, method), LIMIT)).status;
            let raw = || {
                let reply = send_raw_over_socket("127.0.0.1", port, RAW, false, LIMIT);
                parse_raw_response(&reply.unwrap()).status
            };
            // A write of a check says it as well as a read, and so does a raw reply.
            [sent("POST"), sent("GET"), raw(), raw(), sent("GET")]
        });
        assert_eq!(statuses, [429, 200, 429, 200, 429]);
        let came = came.lock().unwrap();
        let waited = [0, 1, 2, 3].map(|at| came[at + 1] - came[at] > Duration::from_millis(900));
        assert_eq!(waited, [true, false, true, false]);
        assert_eq!(pause.pauses().count, 3);
    }

    #[test]
    fn a_429_and_a_503_with_a_time_turn_a_request_away() {
        let told = [("retry-after".to_owned(), "5".to_owned())];
        for (status, headers, away) in [
            (429, &[][..], true),
            (503, &told[..], true),
            (503, &[][..], false),
            (502, &told[..], false),
            (200, &told[..], false),
        ] {
            assert_eq!(turned_away(status, headers), away, "{status} {headers:?}");
        }
    }

    #[test]
    fn a_stop_ends_the_wait_and_nothing_goes_out() {
        let _serial = serial();
        let (port, came) = site(&[]);
        let pause = pause_of(port);
        begin(&pause, port, "60");
        let stop = Arc::new(AtomicBool::new(false));
        let (told, since) = (stop.clone(), Instant::now());
        let sent = std::thread::spawn(move || {
            on_a_thread(move |runtime| {
                stop_on(told);
                pause_on(pause);
                let sent = runtime.block_on(send(&to(port, "GET"), LIMIT)).error;
                let raw = send_raw_over_socket("127.0.0.1", port, RAW, false, LIMIT);
                [sent, raw.err()]
            })
        });
        std::thread::sleep(Duration::from_millis(300));
        assert!(!sent.is_finished());
        stop.store(true, Ordering::Relaxed);
        let why = || Some(STOPPED.to_owned());
        assert_eq!(sent.join().unwrap(), [why(), why()]);
        assert!(since.elapsed() < LIMIT);
        assert_eq!(came.lock().unwrap().len(), 0);
    }

    /// What a person or a session of the scan sends goes out from another thread.
    #[test]
    fn a_thread_that_is_no_check_does_not_wait() {
        let _serial = serial();
        let (port, came) = site(&[]);
        let pause = pause_of(port);
        begin(&pause, port, "60");
        let status = on_a_thread(move |runtime| {
            wait_for_site();
            runtime.block_on(send(&to(port, "GET"), LIMIT)).status
        });
        assert_eq!((status, came.lock().unwrap().len()), (200, 1));
    }

    #[test]
    fn no_pause_comes_into_what_a_check_measures() {
        let _serial = serial();
        let (port, came) = site(&["200 OK", "200 OK", BUSY, BUSY, BUSY, BUSY]);
        let pause = pause_of(port);
        begin(&pause, port, "1");
        let (own, since) = (pause.clone(), Instant::now());
        let last = on_a_thread(move |runtime| {
            pause_on(own.clone());
            // The time of this one is measured around it.
            send_raw_until_headers("127.0.0.1", port, RAW, false, LIMIT).unwrap();
            assert!(since.elapsed() < Duration::from_millis(900));
            runtime.block_on(async {
                let measured = measured().await;
                let first = burst_parallel(&to(port, "POST"), 1, 1, LIMIT).await;
                assert_eq!(first[0].1.status, 200);
                // Another check begins a pause now, and the copies go out together all the same.
                begin(&own, port, "1");
                let copies = burst_parallel(&to(port, "POST"), 3, 3, LIMIT).await;
                assert!(copies.iter().all(|(_, copy)| copy.status == 429));
                drop(measured);
                send(&to(port, "GET"), LIMIT).await.status
            })
        });
        assert_eq!(last, 429);
        let came = came.lock().unwrap();
        assert!(
            came[1] - since > Duration::from_millis(900),
            "the measure waits first"
        );
        assert!(came[4] - came[1] < Duration::from_millis(900));
        assert!(
            came[5] - came[4] > Duration::from_millis(500),
            "and what follows it waits"
        );
        // That of the test twice, and the one of the last answer. The copies began none.
        assert_eq!(pause.pauses().count, 3);
    }
}
