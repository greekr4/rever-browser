//! The readers of an API scan's report: the analysts of its endpoints and answers, and the
//! summaries. What they read is put together here from what the scan has so far, so that
//! they can begin while the last agents of the scan still work ([`Ahead`]). At its end the
//! report asks only about what is new or changed since, and everything they are asked is a
//! line the report would ask about as well.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rever_cli_spec::shelf::ShelfSite;
use rever_core::traffic::StoredRequest;
use rever_scan_report::{ReportInput, ReportMeta};
use rever_ui_apimap::api_map_panel::ApiEndpoint;
use rever_ui_kit::i18n::Lang;

use crate::scan::Seats;
use crate::scan_analysts::{Answers, Shown, Step};
use crate::scan_params::KeptCalls;
use crate::scan_report::{ApiHosts, SiteCalls};
use crate::scan_summary::{Item, Model, NO_LIMIT, Outcome, prompt_version, summarize_together};
use crate::summary_store::Store;

/// What a scan has at one moment, copied out so that nothing waits on its locks.
pub(crate) struct Sources {
    pub(crate) target: String,
    /// When the scan started.
    pub(crate) since: u64,
    pub(crate) live: Vec<Arc<StoredRequest>>,
    pub(crate) kept: KeptCalls,
    pub(crate) tabs: HashSet<u64>,
    pub(crate) calls: SiteCalls,
    /// The map of the scan.
    pub(crate) map: Vec<ApiEndpoint>,
    pub(crate) shelf: Vec<ShelfSite>,
}

/// The rows of a report made from [`Sources`], and what its readers are asked about.
pub(crate) struct Rows {
    pub(crate) captured: Vec<StoredRequest>,
    pub(crate) calls: SiteCalls,
    pub(crate) hosts: ApiHosts,
    pub(crate) input: ReportInput,
    /// The endpoints, for the API analyst and the summaries.
    pub(crate) items: Vec<Item>,
    /// The answers of the server, for its analyst.
    pub(crate) answers: Vec<Shown>,
}

impl Sources {
    pub(crate) fn read(self) -> Rows {
        use crate::{scan_params, scan_report, scan_summary};
        let (target, since) = (self.target.as_str(), self.since);
        let captured = self.kept.merged(&self.live, since, &self.tabs);
        let mut calls = self.calls;
        calls.read(&captured, target, since, &self.tabs);
        calls.include_scan_map(&self.map);
        let seen = scan_report::api_seen(self.map, since);
        let seen = scan_report::scope_seen(seen, &calls, target);
        let mut hosts = scan_report::report_hosts(self.shelf, &seen, &calls, target, &captured);
        scan_params::mark(&mut hosts, &captured, &seen);
        let meta = ReportMeta::default();
        let mut input = scan_report::api_report_input(meta, target, &seen, &hosts, since);
        let masked = scan_summary::credential_names(&input.endpoints, &captured);
        let items = scan_summary::report_items(&mut input.endpoints, &captured);
        let answers =
            crate::scan_analysts::server_answers(target, &input.endpoints, &captured, &masked);
        Rows {
            captured,
            calls,
            hosts,
            input,
            items,
            answers,
        }
    }
}

/// How the readers of a scan are asked.
pub(crate) struct Readers<F> {
    pub(crate) lang: Lang,
    pub(crate) agents: usize,
    pub(crate) seats: Arc<Seats>,
    pub(crate) model: F,
    /// The summaries of earlier scans: none is asked for again.
    pub(crate) store: Option<Store>,
}

/// The readers that began before the report. They leave one seat free, so that the next
/// agent on a page never waits for all of them.
#[derive(Default)]
pub(crate) struct Ahead {
    scan: Option<u64>,
    step: Step,
    asked: Arc<Mutex<Asked>>,
}

/// What was asked so far and is answered or on its way.
#[derive(Default)]
struct Asked {
    items: Vec<Item>,
    answers: Vec<Shown>,
    summaries: Vec<Item>,
    /// The summaries that came of it.
    outcome: Outcome,
    /// The report took the rest ([`Ahead::rest`]) and counts on all of this.
    counted_on: bool,
    /// What is on its way to a summary, or came back without one after that, and why.
    open: Vec<Item>,
    failed: Option<String>,
}

fn not_in<T: Clone + PartialEq>(all: &[T], known: &[T]) -> Vec<T> {
    all.iter()
        .filter(|one| !known.contains(one))
        .cloned()
        .collect()
}

impl Ahead {
    /// Ask about what the scan that started at `scan` has now and was not asked about yet.
    pub(crate) fn start<M: Model + Send + 'static>(
        &mut self,
        scan: u64,
        sources: Sources,
        readers: Readers<impl Fn() -> M + Send + Sync + 'static>,
        wake: impl FnOnce() + Send + 'static,
    ) {
        if self.scan != Some(scan) {
            (self.scan, self.asked) = (Some(scan), Arc::default());
        }
        let asked = self.asked.clone();
        let work = move |stop: &AtomicBool, answers: &Mutex<Answers>| {
            let rows = sources.read();
            ask(&asked, &rows.items, &rows.answers, &readers, stop, answers);
        };
        self.step.start(scan, work, wake);
    }

    /// What of `items` and `answers` is left to ask for the report of the scan: for the API
    /// analyst, for the server analyst and for a summary. What is on its way is not, and
    /// from now on it is asked again here when it fails.
    pub(crate) fn rest(
        &self,
        scan: u64,
        items: &[Item],
        answers: &[Shown],
    ) -> (Vec<Item>, Vec<Shown>, Vec<Item>) {
        if self.scan != Some(scan) {
            return (items.to_vec(), answers.to_vec(), items.to_vec());
        }
        let mut asked = lock(&self.asked);
        asked.counted_on = true;
        (
            not_in(items, &asked.items),
            not_in(answers, &asked.answers),
            not_in(items, &asked.summaries),
        )
    }

    /// Whether sessions of the scan still run.
    pub(crate) fn runs(&self, scan: u64) -> bool {
        self.step.started(scan)
    }

    /// What the analysts answered, once they ended or were stopped.
    pub(crate) fn take(&mut self, scan: u64) -> Option<Answers> {
        self.step.take(scan)
    }

    /// The summaries of the scan so far, and what of them the report will not have.
    pub(crate) fn outcome(&self, scan: u64) -> Outcome {
        if self.scan != Some(scan) {
            return Outcome::default();
        }
        let asked = lock(&self.asked);
        let mut outcome = asked.outcome.clone();
        if !asked.open.is_empty() {
            let none = |item: &&Item| !outcome.summaries.contains_key(&item.key);
            outcome.asked += asked.open.iter().filter(none).count();
            outcome.failed = asked.failed.clone();
        }
        outcome
    }

    /// The sessions, for who stops the scan.
    pub(crate) fn step(&mut self) -> &mut Step {
        &mut self.step
    }
}

fn ask<M: Model + Send>(
    asked: &Mutex<Asked>,
    items: &[Item],
    answers_shown: &[Shown],
    readers: &Readers<impl Fn() -> M + Send + Sync>,
    stop: &AtomicBool,
    answers: &Mutex<Answers>,
) {
    use crate::scan_analysts::{api_questions, server_questions};
    let lang = readers.lang;
    let (items, shown, mut summaries) = {
        let mut asked = lock(asked);
        if asked.counted_on {
            // The report was faster and asks about everything.
            return;
        }
        let summaries = not_in(items, &asked.summaries);
        let summaries = match &readers.store {
            Some(store) => store.reuse(summaries, lang, &prompt_version()).0,
            None => summaries,
        };
        let new = (
            not_in(items, &asked.items),
            not_in(answers_shown, &asked.answers),
            summaries,
        );
        asked.items.extend(new.0.iter().cloned());
        asked.answers.extend(new.1.iter().cloned());
        asked.summaries.extend(new.2.iter().cloned());
        new
    };
    let mut questions = api_questions(&items, lang);
    questions.extend(server_questions(shown.clone(), lang));
    let (seats, model) = ((&*readers.seats, 1), &readers.model);
    // What fails is left for the report. Once that counts on it, it is asked again here.
    for again in [false, true] {
        {
            let mut asked = lock(asked);
            asked.open.clone_from(&summaries);
            asked.failed = Some("its session ended without an answer".to_owned());
        }
        let models = (0..readers.agents).map(|_| model()).collect();
        let (mut made, unanswered) = std::thread::scope(|scope| {
            let made = scope.spawn(|| {
                summarize_together(lang, NO_LIMIT, &summaries, models, seats, stop, &|_| ())
            });
            let agents = readers.agents;
            let unanswered =
                crate::scan_analysts::ask(questions, agents, seats, model, stop, answers);
            let broke = |_| Outcome {
                failed: Some("the summary step stopped on an internal error".to_owned()),
                ..Outcome::default()
            };
            (made.join().unwrap_or_else(broke), unanswered)
        });
        if let Some(store) = &readers.store {
            let now = crate::app::now_ms();
            let _ = store.save(&summaries, &made.summaries, lang, &prompt_version(), now);
        }
        let stopped = stop.load(Ordering::Relaxed);
        let mut asked = lock(asked);
        summaries.retain(|item| !made.summaries.contains_key(&item.key));
        asked.failed = made.failed.take();
        made.asked = made.summaries.len();
        asked.outcome.add(made);
        if !asked.counted_on {
            asked.open.clear();
            asked.summaries.retain(|item| !summaries.contains(item));
            if stopped || !unanswered.is_empty() {
                asked.items.retain(|item| !items.contains(item));
                asked.answers.retain(|answer| !shown.contains(answer));
            }
            return;
        }
        asked.open.clone_from(&summaries);
        if again || stopped || summaries.is_empty() && unanswered.is_empty() {
            return;
        }
        questions = unanswered;
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::scan_summary::{Answer, BATCH};

    /// Answers a question for summaries with one for each line, and any other with nothing.
    /// Fails for a line with `fails` in it, and keeps the lines it read.
    struct Reads(&'static str, Arc<Mutex<Vec<String>>>);

    impl Model for Reads {
        fn ask(&mut self, prompt: &str, _: Duration, _: &AtomicBool) -> Result<Answer, String> {
            let list = ["\nEndpoints:\n", "\nItems:\n"]
                .iter()
                .find_map(|head| prompt.split_once(head))
                .map_or("", |(_, list)| list);
            if !self.0.is_empty() && list.contains(self.0) {
                return Err("limit".to_owned());
            }
            let who = who(prompt);
            let lines: Vec<(&str, &str)> = list
                .lines()
                .filter_map(|line| line.split_once(". "))
                .collect();
            let read = lines.iter().map(|(_, line)| format!("{who} {line}"));
            lock(&self.1).extend(read);
            let made = lines.iter().map(
                |(id, _)| serde_json::json!({"id": id.parse::<u32>().unwrap_or(0), "purpose": "Does it.", "detail": "-"}),
            );
            let text = match who {
                "summary" => serde_json::Value::from_iter(made).to_string(),
                _ => "[]".to_owned(),
            };
            Ok(Answer {
                text,
                tokens: 5,
                model: None,
            })
        }
    }

    fn who(prompt: &str) -> &'static str {
        if prompt.contains("short summaries") {
            "summary"
        } else {
            "analyst"
        }
    }

    /// [`Reads`], but the first `times` sessions of the summaries fail and as many of the
    /// analyst, each after the report took the rest.
    struct FailsLate {
        times: usize,
        report: Arc<Ahead>,
        items: Vec<Item>,
        tried: Arc<Mutex<Vec<&'static str>>>,
    }

    impl Model for FailsLate {
        fn ask(
            &mut self,
            prompt: &str,
            within: Duration,
            stop: &AtomicBool,
        ) -> Result<Answer, String> {
            let (left, _, summaries) = self.report.rest(7, &self.items, &[]);
            assert_eq!((left, summaries), (vec![], vec![]));
            let before = {
                let mut tried = lock(&self.tried);
                tried.push(who(prompt));
                tried.iter().filter(|one| **one == who(prompt)).count() - 1
            };
            if before < self.times {
                return Err("limit".to_owned());
            }
            Reads("", Arc::default()).ask(prompt, within, stop)
        }
    }

    /// What [`FailsLate`] was asked, and the line and the answers that came of it.
    fn fails_late(times: usize) -> (Vec<&'static str>, String, usize) {
        let items = [item("/a", "GET /a"), item("/b", "GET /b")];
        let report = Arc::new(Ahead {
            scan: Some(7),
            ..Ahead::default()
        });
        let tried: Arc<Mutex<Vec<&str>>> = Arc::default();
        let readers = Readers {
            lang: Lang::En,
            agents: 2,
            seats: Arc::default(),
            model: || FailsLate {
                times,
                report: report.clone(),
                items: items.to_vec(),
                tried: tried.clone(),
            },
            store: None,
        };
        let (stop, answers) = (AtomicBool::new(false), Mutex::default());
        ask(&report.asked, &items, &[], &readers, &stop, &answers);
        let mut tried = lock(&tried).clone();
        tried.sort_unstable();
        let answered = lock(&answers).answered;
        (tried, report.outcome(7).log_line(), answered)
    }

    fn item(path: &str, line: &str) -> Item {
        let key = crate::scan_summary::key("a.test", "GET", path);
        Item {
            key,
            line: line.to_owned(),
            earlier: false,
        }
    }

    fn read_ahead(asked: &Mutex<Asked>, items: &[Item], fails: &'static str) -> Vec<String> {
        let read: Arc<Mutex<Vec<String>>> = Arc::default();
        let (seen, answers) = (read.clone(), Mutex::default());
        let readers = Readers {
            lang: Lang::En,
            agents: 2,
            seats: Arc::default(),
            model: move || Reads(fails, seen.clone()),
            store: None,
        };
        ask(
            asked,
            items,
            &[],
            &readers,
            &AtomicBool::new(false),
            &answers,
        );
        let mut read = lock(&read).clone();
        read.sort();
        read
    }

    fn rest_of(asked: Asked, items: &[Item]) -> [usize; 2] {
        let ahead = Ahead {
            scan: Some(7),
            asked: Arc::new(Mutex::new(asked)),
            ..Ahead::default()
        };
        // Another scan has nothing asked.
        assert_eq!(ahead.rest(8, items, &[]).0.len(), items.len());
        let (analyst, _, summaries) = ahead.rest(7, items, &[]);
        [analyst.len(), summaries.len()]
    }

    #[test]
    fn the_report_asks_only_about_what_is_new_or_changed_since() {
        let asked = Mutex::default();
        let first = [item("/a", "GET /a"), item("/b", "GET /b")];
        let read = read_ahead(&asked, &first, "");
        assert_eq!(
            read,
            [
                "analyst GET a.test/a",
                "analyst GET a.test/b",
                "summary GET /a",
                "summary GET /b"
            ]
        );
        // One answered with another status since, and one is new.
        let second = [
            item("/a", "GET /a"),
            item("/b", "GET /b | status: 404"),
            item("/c", "GET /c"),
        ];
        let read = read_ahead(&asked, &second, "");
        assert_eq!(read.len(), 4);
        assert!(!read.iter().any(|line| line.ends_with("/a")), "{read:?}");
        let asked = asked.into_inner().unwrap();
        assert_eq!((asked.outcome.summaries.len(), asked.outcome.calls), (3, 2));
        assert_eq!(rest_of(asked, &second), [0, 0]);
    }

    #[test]
    fn what_had_no_answer_is_left_for_the_report() {
        let asked = Mutex::default();
        let items: Vec<Item> = (0..BATCH + 1)
            .map(|n| item(&format!("/n{n}"), &format!("GET /n{n}.")))
            .collect();
        // The second batch of summaries fails, and so does a session of the analyst.
        read_ahead(&asked, &items, "GET /n40.");
        let asked = asked.into_inner().unwrap();
        assert_eq!(asked.outcome.failed, None);
        assert_eq!(rest_of(asked, &items), [BATCH + 1, 1]);
    }

    #[test]
    fn what_fails_once_the_report_took_the_rest_is_asked_again() {
        let (tried, line, answered) = fails_late(1);
        assert_eq!(tried, ["analyst", "analyst", "summary", "summary"]);
        assert_eq!(answered, 1);
        assert_eq!(
            line,
            "Summarized 2 of 2 endpoint(s) in 2 call(s) and 5 tokens"
        );
    }

    #[test]
    fn what_fails_again_is_named_with_its_reason() {
        let (tried, line, answered) = fails_late(9);
        assert_eq!(tried, ["analyst", "analyst", "summary", "summary"]);
        assert_eq!(answered, 0);
        assert_eq!(
            line,
            "Summarized 0 of 2 endpoint(s) in 2 call(s) and 0 tokens. Summaries stopped: \
             limit. The report is written without the rest"
        );
    }

    #[test]
    fn readers_the_report_was_faster_than_ask_nothing() {
        let items = [item("/a", "GET /a")];
        let ahead = Ahead {
            scan: Some(7),
            ..Ahead::default()
        };
        assert_eq!(ahead.rest(7, &items, &[]).2.len(), 1);
        assert_eq!(read_ahead(&ahead.asked, &items, ""), [""; 0]);
        assert_eq!(ahead.outcome(7), Outcome::default());
    }
}
