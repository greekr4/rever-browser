//! The row of tabs a Red Team scan works through its list with: how many live at once,
//! which close, and in which order the pages come.

use super::*;
use rstest::rstest;

const LAB: &str = "http://127.0.0.1:8099/";

fn page(n: usize) -> String {
    format!("{LAB}page/{n}")
}

/// The app's side of a Red Team scan without the app: it opens and closes tabs at once and
/// counts them. The test starts and ends the page workers itself.
struct Row {
    scan: ScanRun,
    /// The numbers of the tabs that are open.
    open: Vec<usize>,
    /// The most tabs that were open at once.
    most: usize,
    /// The pages a tab was asked for, in order.
    opened: Vec<String>,
    /// The pages a worker started on, in order.
    worked: Vec<String>,
    closed: Vec<usize>,
    /// The page whose tab does not open.
    refused: Option<String>,
    /// The page whose workers all fail.
    failing: Option<String>,
}

impl Row {
    /// A scan whose discovery just found the pages 1 to `pages`.
    fn of(pages: usize) -> Self {
        let mut scan = ScanRun::new(LAB, None, "readonly");
        scan.links = (1..=pages).map(page).collect();
        // The pool starts nothing of its own.
        scan.pause_until = Some(Instant::now() + Duration::from_secs(3600));
        let mut actions = Vec::new();
        scan.enter_workers(&mut no_session, &[], &mut actions);
        let mut row = Self {
            scan,
            open: Vec::new(),
            most: 0,
            opened: Vec::new(),
            worked: Vec::new(),
            closed: Vec::new(),
            refused: None,
            failing: None,
        };
        row.answer(actions);
        row
    }

    fn answer(&mut self, actions: Vec<ScanAction>) {
        for action in actions {
            match action {
                ScanAction::OpenTab(url) => {
                    self.opened.push(url.clone());
                    let tab = (self.refused.as_ref() != Some(&url)).then_some(self.opened.len());
                    self.open.extend(tab);
                    self.most = self.most.max(self.open.len());
                    self.scan.tab_opened(&url, tab);
                }
                ScanAction::CloseTab(tab) => {
                    self.open.retain(|open| *open != tab);
                    self.closed.push(tab);
                }
                _ => {}
            }
        }
    }

    /// Start a worker on each page that has its tab, as many as may run at once.
    fn start_workers(&mut self) {
        while self.scan.pool.len() < self.scan.agent_slots() {
            let ready = |job: &Job| self.scan.open_tab(&job.url).is_some();
            let Some(at) = self.scan.queue.iter().position(ready) else {
                return;
            };
            let job = self.scan.queue.remove(at).unwrap();
            let tab = self.scan.open_tab(&job.url).unwrap();
            assert!(self.open.contains(&tab), "a worker in the closed tab {tab}");
            self.worked.push(job.url.clone());
            let mut turn = live_turn(&job.url);
            turn.job = Some(job);
            self.scan.pool.push(turn);
        }
    }

    /// The worker that started first ends.
    fn end_worker(&mut self) {
        let turn = &mut self.scan.pool[0];
        turn.done = true;
        turn.failed = (turn.url == self.failing).then(|| "API Error: 500".to_owned());
    }

    fn pump(&mut self) {
        let actions = self.scan.pump(&mut no_session, &[]);
        self.scan.pause_until = Some(Instant::now() + Duration::from_secs(3600));
        self.answer(actions);
    }

    /// Every tab has been open long enough to be given back.
    fn wait(&mut self) {
        for agent in &mut self.scan.agent_tabs {
            agent.since = agent.since.checked_sub(PAGE_STAYS).unwrap();
        }
    }

    /// One more worker ends and the scan goes on.
    fn finish_one(&mut self) {
        self.start_workers();
        self.end_worker();
        self.wait();
        self.pump();
    }

    /// Work through the list to the report.
    fn run(mut self) -> Self {
        for _ in 0..300 {
            if self.scan.phase == Phase::Report {
                return self;
            }
            self.finish_one();
        }
        panic!("the scan did not end: {} worked", self.worked.len());
    }
}

fn no_session(_: &str) -> Result<AgentSession, String> {
    Err("no session in a test".to_owned())
}

#[rstest]
#[case(1, 2)]
#[case(2, 4)]
#[case(4, 8)]
#[case(16, 8)]
fn a_scan_holds_two_tabs_for_each_session_and_8_at_most(
    #[case] sessions: usize,
    #[case] tabs: usize,
) {
    assert_eq!(red_team_tabs(sessions), tabs);
}

#[test]
fn a_scan_of_8_pages_opens_them_at_once_and_closes_none_before_its_end() {
    let list: Vec<String> = (1..=8).map(page).collect();
    let row = Row::of(8);
    assert_eq!(row.opened, list);
    let row = row.run();
    assert_eq!((row.opened, row.worked), (list.clone(), list));
    assert_eq!((row.open.len(), row.closed.len()), (8, 0));
}

#[test]
fn a_long_list_is_worked_through_in_order_with_8_tabs() {
    let list: Vec<String> = (1..=57).map(page).collect();
    let row = Row::of(57).run();
    assert_eq!((row.most, row.open.len()), (8, 8));
    assert_eq!(row.closed, (1..=49).collect::<Vec<_>>());
    assert_eq!((row.opened, row.worked), (list.clone(), list));
}

#[test]
fn a_page_that_fails_or_does_not_open_does_not_stop_the_row() {
    let mut row = Row::of(20);
    row.failing = Some(page(1));
    row.refused = Some(page(11));
    let row = row.run();
    let pages: std::collections::BTreeSet<&String> = row.worked.iter().collect();
    assert_eq!((pages.len(), row.opened.len(), row.most), (19, 20, 8));
    assert_eq!(row.scan.pages_progress(), "20 of 20");
}

/// Somebody closes the tab of a page that waits for its worker, and that of one at work whose
/// worker fails then: both pages get another tab.
#[test]
fn a_page_whose_tab_somebody_closed_gets_another_one() {
    let mut row = Row::of(20);
    row.start_workers();
    row.failing = Some(page(1));
    for tab in [1, 6] {
        row.open.retain(|open| *open != tab);
        row.scan.tab_closed(tab);
    }
    let row = row.run();
    let pages: std::collections::BTreeSet<&String> = row.worked.iter().collect();
    assert_eq!((pages.len(), row.most), (20, 8));
    let again = |n: usize| row.opened.iter().filter(|url| **url == page(n)).count();
    assert_eq!([1, 2, 6, 7].map(again), [2, 1, 2, 1]);
}

/// The site refuses all pages, and their tabs are closed before the pause is over.
#[test]
fn pages_whose_tabs_all_close_in_a_pause_get_other_tabs() {
    let mut row = Row::of(8);
    let refused = (1..=8).map(|n| StoredRequest {
        method: "GET".to_owned(),
        url: page(n),
        resource_type: "Document".to_owned(),
        status: Some(429),
        started_at: crate::app::now_ms(),
        response_headers: Some([("retry-after".to_owned(), "1".to_owned())].into()),
        tab_id: Some(7),
        ..StoredRequest::default()
    });
    let refused: Vec<StoredRequest> = refused.collect();
    let refused: Vec<&StoredRequest> = refused.iter().collect();
    row.scan.hear_answers(&refused, &[7].into());
    row.pump();
    (1..=8).for_each(|tab| row.scan.tab_closed(tab));
    row.open.clear();
    row.scan.site_pause.wait(|| false);
    row.pump();
    // What the app says of a load into a closed tab.
    (1..=8).for_each(|n| row.scan.tab_lost(&page(n)));
    row.pump();
    assert_eq!(row.open.len(), 8);
    let row = row.run();
    let pages: std::collections::BTreeSet<&String> = row.worked.iter().collect();
    assert_eq!((pages.len(), row.most), (8, 8));
}

#[test]
fn a_done_page_keeps_its_tab_until_another_page_needs_it() {
    let mut row = Row::of(9);
    row.start_workers();
    row.end_worker();
    row.pump();
    // The page may still be loading.
    assert_eq!((row.closed.len(), row.opened.len()), (0, 8));
    row.wait();
    row.pump();
    assert_eq!((row.closed.clone(), row.opened.len()), (vec![1], 9));
    // Nobody waits any more.
    row.finish_one();
    assert_eq!(row.closed, [1]);
}

#[test]
fn a_rate_limit_leaves_fewer_tabs_open() {
    let mut row = Row::of(57);
    row.scan.slow_down("429 rate limit");
    for _ in 0..12 {
        row.finish_one();
    }
    assert_eq!((row.scan.agent_slots(), row.open.len()), (2, 4));
}

#[test]
fn the_progress_counts_the_pages_that_are_done() {
    let mut row = Row::of(57);
    assert_eq!(row.scan.pages_progress(), "0 of 57");
    for _ in 0..12 {
        row.finish_one();
    }
    assert_eq!(row.scan.pages_progress(), "12 of 57");
}

#[test]
fn the_progress_shows_the_limit_until_the_list_is_known() {
    let limited = ScanRun::new(LAB, 8, "full");
    let all = ScanRun::new(LAB, None, "full");
    assert_eq!(
        [limited.pages_progress(), all.pages_progress()],
        ["0 of 8", "0 of 200"]
    );
}

#[test]
fn the_tabs_of_a_long_list_stay_8_agents() {
    let row = Row::of(57).run();
    let agents = row.scan.agents();
    let numbers: Vec<u32> = agents.iter().map(|agent| agent.number).collect();
    assert_eq!(numbers, (1..=8).collect::<Vec<_>>());
    let mut tabs: Vec<usize> = agents.iter().map(|agent| agent.tab).collect();
    tabs.sort_unstable();
    assert_eq!(tabs, row.open);
}

#[test]
fn a_stopped_scan_says_how_many_pages_it_did_not_start() {
    // One page is done and three have a worker.
    let mut row = Row::of(57);
    row.finish_one();
    row.scan.stop();
    row.pump();
    let said = |line: &ScanLine| line.text == "53 page(s) were not started";
    assert!(row.scan.log.iter().any(said), "{:?}", row.scan.log);
    assert_eq!(row.scan.pages_seen(), 9);
}

#[rstest]
#[case::empty("", Some(24), None)]
#[case::blank("  ", Some(24), None)]
#[case::a_number("12", Some(12), Some(12))]
#[case::none("0", Some(1), Some(1))]
#[case::more_than_there_are_links("500", Some(200), Some(200))]
#[case::all("all", None, None)]
#[case::all_in_capitals(" ALL ", None, None)]
#[case::all_as_the_korean_field_shows_it("전체", None, None)]
#[case::something_else("many", Some(24), None)]
fn the_page_field_takes_a_number_or_all(
    #[case] text: &str,
    #[case] red_team: Option<u32>,
    #[case] api_scan: Option<u32>,
) {
    assert_eq!(
        [ScanPurpose::RedTeam, ScanPurpose::ApiScan].map(|purpose| typed_pages(purpose, text)),
        [red_team, api_scan]
    );
}

/// The first page called `first?id=1` once, then the pages after it polled `polls` times and
/// maybe called `then`. The checks read only what a store of 5,000 rows still has.
#[rstest]
#[case(4_999, None, 0)]
#[case(5_000, None, 1)]
#[case(4_999, Some("first?id=2"), 0)]
// Without its parameter it is another thing to check.
#[case(4_999, Some("first"), 1)]
fn the_report_says_how_many_calls_of_earlier_pages_were_not_checked(
    #[case] polls: usize,
    #[case] then: Option<&str>,
    #[case] missed: usize,
) {
    let mut scan = ScanRun::new(LAB, None, "readonly");
    let (since, purpose) = (scan.since_ms, ScanPurpose::RedTeam);
    let mut store = rever_core::traffic::TrafficStore::default();
    crate::scan_params::ScanCapture::attach(&scan.capture, &mut store, since, purpose);
    store.set_scanning(true, since);
    scan.capture.lock().unwrap().tabs.insert(7);
    let calls = std::iter::once("first?id=1")
        .chain(std::iter::repeat_n("poll", polls))
        .chain(then);
    for (id, path) in calls.enumerate() {
        let call = rever_core::traffic::RequestPatch {
            request_id: format!("r{id}"),
            url: Some(format!("{LAB}api/{path}")),
            method: Some("GET".to_owned()),
            resource_type: Some("Fetch".to_owned()),
            status: Some(200),
            tab_id: Some(7),
            ..Default::default()
        };
        store.upsert(call, since + 1);
    }
    let rows = store.live_snapshot();
    let captured: Vec<CapturedRequest> = rows.iter().map(|row| (&**row).into()).collect();
    scan.enter_probes(&mut no_session, &captured, &mut Vec::new());
    let said = "Calls of earlier pages not checked: 1. Their requests were no longer stored. \
                A scan keeps at most 5,000.";
    let notes = scan.notes(Lang::En);
    assert_eq!(notes, vec![said; missed]);
}

#[test]
fn a_scan_that_waits_for_its_pages_copies_no_request() {
    let mut scan = Row::of(12).scan;
    scan.pump_rows(&mut no_session, &|| unreachable!("the rows were read"));
    assert_eq!(scan.pages_progress(), "0 of 12");
}
