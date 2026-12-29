//! The pause of a scan whose site says that it gets too many requests. All parts of one scan
//! share it: what one of them hears holds the others too.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::scope::same_site;

/// A pause without a word of the site on how long.
const USUAL: Duration = Duration::from_secs(10);
/// The longest one, and all of one scan together.
const LONGEST: Duration = Duration::from_secs(60);
const IN_ALL: Duration = Duration::from_secs(5 * 60);
/// How often who waits looks whether it still has to.
pub const STEP: Duration = Duration::from_millis(100);

/// Epoch milliseconds, as the captured requests have them.
pub fn now_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |since| since.as_millis() as u64)
}

/// One answer of the site, as [`SitePause::answered`] reads it.
#[derive(Clone, Copy, Debug)]
pub struct Answer<'a> {
    pub url: &'a str,
    /// When the request left, in epoch milliseconds.
    pub sent_ms: u64,
    pub status: u16,
    pub retry_after: Option<&'a str>,
    /// It is the answer to a page and not to a call.
    pub is_page: bool,
}

/// What the pauses of a scan came to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pauses {
    pub count: u32,
    /// How long they take.
    pub time: Duration,
    /// The status that began the last one, and how long that one is.
    pub last: (u16, Duration),
    /// The site still said so when the time of all pauses was used up.
    pub used_up: bool,
}

#[derive(Debug)]
pub struct SitePause {
    target: String,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    ends: Option<Instant>,
    /// The same end in epoch milliseconds, and the start of the scan before the first pause. A
    /// request from before says nothing new.
    heard_ms: u64,
    pauses: Pauses,
    pages: HashMap<String, Page>,
}

/// What a page got when it was asked for.
#[derive(Debug, Default)]
struct Page {
    /// When the last request that was answered left, and whether the site refused it.
    last: (u64, bool),
    given: bool,
}

impl SitePause {
    /// For a scan of `target` that starts now.
    pub fn new(target: &str) -> Self {
        Self {
            target: target.to_owned(),
            state: Mutex::new(State {
                ends: None,
                heard_ms: now_ms(),
                pauses: Pauses::default(),
                pages: HashMap::new(),
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Begins a pause when `answer` asks for one, and keeps what a page got. A 503 asks for one
    /// with a Retry-After or in place of a page: without both it is often one broken call.
    pub fn answered(&self, answer: Answer) {
        let asks = match answer.status {
            429 => true,
            503 => answer.is_page || answer.retry_after.is_some(),
            _ => false,
        };
        let moves = matches!(answer.status, 301 | 302 | 303 | 307 | 308);
        if !same_site(&self.target, answer.url) || moves || !asks && !answer.is_page {
            return;
        }
        let mut state = self.state();
        if answer.is_page {
            let page = state.pages.entry(answer.url.to_owned()).or_default();
            page.last = page.last.max((answer.sent_ms, asks));
            page.given |= !asks;
        }
        if !asks || answer.sent_ms < state.heard_ms {
            return;
        }
        let left = IN_ALL.saturating_sub(state.pauses.time);
        if left.is_zero() {
            state.pauses.used_up = true;
            return;
        }
        // shortcut: a date is not read, add a parser when sites are seen that send one
        let asked = answer.retry_after.and_then(|text| text.trim().parse().ok());
        let time = asked.map_or(USUAL, Duration::from_secs);
        let time = time.clamp(Duration::from_secs(1), LONGEST).min(left);
        // In this order what leaves right after the pause is never from before its end.
        state.heard_ms = now_ms() + time.as_millis() as u64;
        state.ends = Some(Instant::now() + time);
        state.pauses.count += 1;
        state.pauses.time += time;
        state.pauses.last = (answer.status, time);
    }

    /// How long the pause still takes, zero without one.
    pub fn left(&self) -> Duration {
        let ends = self.state().ends;
        ends.map_or(Duration::ZERO, |ends| {
            ends.saturating_duration_since(Instant::now())
        })
    }

    pub fn is_on(&self) -> bool {
        !self.left().is_zero()
    }

    /// Holds this thread until the pause is over or `ended` says that nobody waits any more.
    /// Never for the thread of the window.
    pub fn wait(&self, ended: impl Fn() -> bool) {
        while self.is_on() && !ended() {
            std::thread::sleep(self.left().min(STEP));
        }
    }

    /// The scan asks for nothing any more: this ends the pause, and none begins after it.
    pub fn end(&self) {
        let left = self.left();
        let mut state = self.state();
        state.pauses.time = state.pauses.time.saturating_sub(left);
        (state.ends, state.heard_ms) = (None, u64::MAX);
    }

    /// Whether the site had no time for `page` when it was asked for it last. Not once the time
    /// for pauses is used up: what is asked for once more then would most likely be refused too.
    pub fn refused(&self, page: &str) -> bool {
        let state = self.state();
        !state.pauses.used_up && state.pages.get(page).is_some_and(|page| page.last.1)
    }

    /// Whether the site gave `page` at least once.
    pub fn gave(&self, page: &str) -> bool {
        self.state().pages.get(page).is_some_and(|page| page.given)
    }

    pub fn pauses(&self) -> Pauses {
        self.state().pauses
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = "https://shop.test/";
    /// A request that leaves after any pause.
    const LATER: u64 = u64::MAX - 1;

    fn answer(status: u16, retry_after: Option<&'static str>) -> Answer<'static> {
        Answer {
            url: "https://shop.test/api/orders",
            sent_ms: LATER,
            status,
            retry_after,
            is_page: false,
        }
    }

    #[test]
    fn a_refused_page_is_known_until_the_time_is_used_up() {
        let pause = SitePause::new(SITE);
        let page = |url, status| Answer {
            url,
            is_page: true,
            ..answer(status, Some("60"))
        };
        pause.answered(answer(429, None));
        // The second one of the same moment begins no pause of its own.
        let same_moment = Answer {
            sent_ms: now_ms(),
            ..page("https://shop.test/b", 429)
        };
        for answer in [page("https://shop.test/a", 503), same_moment] {
            pause.answered(answer);
        }
        pause.answered(page("https://shop.test/c", 404));
        let refused = |page: &str| pause.refused(&format!("https://shop.test/{page}"));
        assert_eq!(
            ["a", "b", "c", "api/orders"].map(refused),
            [true, true, false, false]
        );
        for _ in 0..6 {
            pause.answered(answer(429, Some("60")));
        }
        assert!(pause.pauses().used_up && !refused("a"));
    }

    #[test]
    fn the_last_answer_of_a_page_says_whether_the_site_refused_it() {
        let got = |status, sent_ms| Answer {
            is_page: true,
            sent_ms,
            ..answer(status, None)
        };
        let page = "https://shop.test/api/orders";
        for (rows, refused, gave) in [
            ([(200, 1), (429, 2)], true, true),
            ([(429, 2), (200, 1)], true, true),
            ([(429, 1), (200, 2)], false, true),
            ([(200, 2), (503, 1)], false, true),
            // A redirect is not the page yet.
            ([(429, 1), (302, 2)], true, false),
        ] {
            let pause = SitePause::new(SITE);
            for (status, sent_ms) in rows {
                pause.answered(got(status, sent_ms));
            }
            let is = (pause.refused(page), pause.gave(page));
            assert_eq!(is, (refused, gave), "{rows:?}");
        }
    }

    #[test]
    fn a_busy_answer_of_the_own_site_begins_a_pause() {
        let page = |status| Answer {
            is_page: true,
            ..answer(status, None)
        };
        let at = |url| Answer {
            url,
            ..answer(429, None)
        };
        let old = Answer {
            sent_ms: now_ms() - 1_000,
            ..answer(429, None)
        };
        for (answer, secs) in [
            (answer(429, None), 10),
            (answer(429, Some("5")), 5),
            (answer(429, Some("0")), 1),
            (answer(429, Some("900")), 60),
            (answer(429, Some("Tue, 29 Dec 2026 10:00:00 GMT")), 10),
            (answer(503, None), 0),
            (answer(503, Some("7")), 7),
            (page(503), 10),
            (page(502), 0),
            (answer(200, Some("5")), 0),
            (at("https://api.shop.test/x"), 10),
            (at("https://other.test/x"), 0),
            // From before the scan.
            (old, 0),
        ] {
            let pause = SitePause::new(SITE);
            pause.answered(answer);
            let time = Duration::from_secs(secs);
            assert_eq!(pause.pauses().time, time, "{answer:?}");
            assert!(pause.left() <= time);
            assert_eq!(pause.is_on(), secs > 0, "{answer:?}");
        }
        // Each port of this computer is a site.
        let local = SitePause::new("http://127.0.0.1:8099/");
        local.answered(at("http://127.0.0.1:8098/"));
        assert!(!local.is_on());
        local.answered(at("http://localhost:8099/x"));
        assert!(local.is_on());
    }

    #[test]
    fn what_left_before_the_end_of_a_pause_begins_no_other_one() {
        let pause = SitePause::new(SITE);
        let sent = |sent_ms| Answer {
            sent_ms,
            ..answer(429, Some("1"))
        };
        pause.answered(sent(now_ms()));
        pause.answered(sent(now_ms()));
        assert_eq!(pause.pauses().count, 1);
        pause.wait(|| false);
        assert!(!pause.is_on());
        pause.answered(sent(now_ms() - 500));
        assert_eq!(pause.pauses().count, 1);
        pause.answered(sent(now_ms()));
        assert_eq!(pause.pauses().count, 2);
    }

    #[test]
    fn the_pauses_of_a_scan_end_after_five_minutes_in_all() {
        let pause = SitePause::new(SITE);
        for _ in 0..4 {
            pause.answered(answer(429, Some("70")));
        }
        pause.answered(answer(429, Some("50")));
        // What is left of the time.
        pause.answered(answer(429, Some("60")));
        let pauses = pause.pauses();
        assert_eq!(pauses.last, (429, Duration::from_secs(10)));
        assert_eq!((pauses.count, pauses.used_up), (6, false));
        assert_eq!(pauses.time, Duration::from_secs(300));
        pause.answered(answer(429, Some("60")));
        let after = pause.pauses();
        assert_eq!((after.count, after.used_up), (6, true));
        assert_eq!(after.time, pauses.time);
    }

    #[test]
    fn a_wait_ends_when_nobody_waits_any_more_and_with_the_scan() {
        let pause = SitePause::new(SITE);
        pause.answered(answer(429, Some("60")));
        let since = Instant::now();
        pause.wait(|| true);
        std::thread::scope(|threads| {
            threads.spawn(|| pause.wait(|| false));
            std::thread::sleep(Duration::from_millis(200));
            pause.end();
        });
        assert!(since.elapsed() < Duration::from_secs(10));
        // Only what was waited counts, and nothing begins a pause after the end.
        pause.answered(answer(429, Some("60")));
        assert!(!pause.is_on());
        let pauses = pause.pauses();
        assert_eq!(pauses.count, 1);
        assert!(pauses.time < Duration::from_secs(10), "{pauses:?}");
    }
}
