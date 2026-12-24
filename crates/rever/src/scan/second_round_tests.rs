//! The second round of an API scan: who gets what the explorers left open, and when the
//! scan ends. What counts as open is tested where it is kept, in `explore_ledger` and
//! `explore_share` of rever-tools-browser.

use super::explore_first_tests::{LAB, Stage, page};
use super::*;

/// An exploring API scan whose scripts name `calls`, all loaded by the page `on`.
fn api_scan(pages: Option<u32>, calls: &[&str], on: Option<&str>) -> Stage {
    let mut scan = ScanRun::api_scan(LAB, pages);
    scan.set_explore(true, false);
    let mut stage = Stage::of(scan);
    stage.named = calls
        .iter()
        .map(|call| NamedCall {
            call: (*call).to_owned(),
            page: on.map(page),
        })
        .collect();
    stage
}

#[test]
fn a_call_only_the_scripts_name_gets_one_agent_after_the_pages_are_done() {
    let mut stage = api_scan(None, &["POST /api/reviews"], Some("products/1"));
    assert_eq!(
        stage.run(),
        [
            "open /",
            "start explore",
            "read scripts",
            "load /products/1",
            "start second_look",
            // The scripts name it again and nobody is sent again.
            "read scripts",
        ]
    );
}

#[test]
fn an_agent_of_the_second_round_is_asked_for_its_calls() {
    let mut stage = api_scan(None, &["POST /api/reviews"], None);
    stage.run();
    let last = stage.prompts.last().unwrap();
    assert!(last.contains("  * POST /api/reviews\n"), "{last}");
}

#[test]
fn calls_are_handed_out_a_few_at_a_time() {
    let calls: Vec<String> = (0..11).map(|n| format!("GET /api/part{n}")).collect();
    let calls: Vec<&str> = calls.iter().map(String::as_str).collect();
    let mut stage = api_scan(None, &calls, None);
    let looks = stage
        .run()
        .iter()
        .filter(|step| *step == "start second_look");
    assert_eq!(looks.count(), 3);
}

#[test]
fn the_users_page_limit_holds_in_the_second_round() {
    let calls: Vec<String> = (0..11).map(|n| format!("GET /api/part{n}")).collect();
    let calls: Vec<&str> = calls.iter().map(String::as_str).collect();
    let mut stage = api_scan(Some(1), &calls, None);
    let looks = stage
        .run()
        .iter()
        .filter(|step| *step == "start second_look");
    assert_eq!(looks.count(), 1);
}

#[test]
fn what_the_page_limit_leaves_out_is_counted_in_calls() {
    let calls: Vec<String> = (0..11).map(|n| format!("GET /api/part{n}")).collect();
    let calls: Vec<&str> = calls.iter().map(String::as_str).collect();
    let mut stage = api_scan(Some(1), &calls, None);
    stage.run();
    let text = "6 open form(s), control(s) or call(s) are left out at the page limit";
    assert!(stage.scan.log.iter().any(|line| line.text == text));
}

#[test]
fn a_scan_whose_tabs_are_all_gone_ends_with_jobs_left() {
    let calls: Vec<String> = (0..11).map(|n| format!("GET /api/part{n}")).collect();
    let calls: Vec<&str> = calls.iter().map(String::as_str).collect();
    let mut stage = api_scan(None, &calls, None);
    stage.no_tabs = true;
    let started = stage.run().contains(&"start second_look".to_owned());
    assert_eq!((started, &stage.scan.phase), (false, &Phase::Report));
}

/// An agent of the second round for one call, on the page `on` in tab 1.
fn look(on: &str) -> Turn {
    let mut turn = live_turn(&page(on));
    turn.job = Some(Job {
        lead: Some(Lead::Calls(vec!["GET /api/a".to_owned()])),
        ..Job::new(page(on))
    });
    turn
}

#[test]
fn a_new_page_an_agent_of_the_second_round_comes_through_gets_an_explorer() {
    let mut stage = api_scan(None, &[], None);
    stage.run();
    let mut scan = stage.scan;
    scan.phase = Phase::Workers;
    scan.share.start();
    scan.share.add_worker(1);
    let mut turn = look("cart");
    scan.tab_of.insert(page("cart"), 1);
    scan.check_explore(&mut turn, &format!("url: {}", page("reports")));
    let queued: Vec<(&str, bool)> = scan
        .queue
        .iter()
        .map(|job| (job.url.as_str(), job.lead.is_some()))
        .collect();
    let shape = shape_of(&page("reports")).unwrap();
    assert_eq!(
        (queued, scan.share.claim_page(2, &shape)),
        (
            vec![(page("reports").as_str(), false)],
            Some(PageClaim::Won)
        )
    );
}

#[test]
fn a_group_that_had_its_repeats_keeps_the_jobs_of_the_second_round() {
    let mut scan = ScanRun::api_scan(LAB, None);
    scan.set_explore(true, false);
    let url = page("settings/profile");
    let (group, key) = scan.repeat_groups(&url).remove(0);
    scan.queue.extend(look("settings/profile").job);
    scan.queue.push_back(Job::new(page("settings/keys")));
    scan.close_group(group, key);
    let left: Vec<&str> = scan.queue.iter().map(|job| job.url.as_str()).collect();
    assert_eq!(left, [url]);
}

#[test]
fn two_spellings_of_an_address_are_one_page() {
    let mut scan = ScanRun::api_scan("127.0.0.1:8099", None);
    scan.set_explore(true, false);
    scan.opened.push("127.0.0.1:8099".to_owned());
    scan.second_round_jobs(vec![
        (LAB.to_owned(), Lead::Calls(vec!["GET /api/a".to_owned()])),
        (LAB.to_owned(), Lead::Calls(vec!["GET /api/b".to_owned()])),
    ]);
    scan.queue_leads();
    let queued: Vec<&str> = scan.queue.iter().map(|job| job.url.as_str()).collect();
    assert_eq!((queued, scan.leads_waiting()), (vec!["127.0.0.1:8099"], 1));
}

#[test]
fn a_page_of_another_site_is_never_opened_for_a_call() {
    let mut stage = api_scan(None, &[], None);
    stage.named = vec![NamedCall {
        call: "GET /api/a".to_owned(),
        page: Some("https://other.example.test/".to_owned()),
    }];
    assert!(stage.run().contains(&"load /".to_owned()));
}

#[test]
fn a_scan_without_explorers_has_no_second_round() {
    let mut stage = Stage::of(ScanRun::api_scan(LAB, 2));
    stage.named = vec![NamedCall {
        call: "GET /api/a".to_owned(),
        page: None,
    }];
    assert!(!stage.run().contains(&"read scripts".to_owned()));
}

#[test]
fn a_red_team_scan_has_no_second_round() {
    let mut scan = ScanRun::new(LAB, 8, "full");
    scan.plan_explore(true, false, None);
    let mut stage = Stage::discovered(scan, &[]);
    assert!(!stage.run().contains(&"read scripts".to_owned()));
}

#[test]
fn a_form_gets_more_actions_than_a_look_at_controls() {
    let form = Lead::Form {
        fields: vec!["textbox \"Name\"".to_owned()],
        after: None,
    };
    let controls = Lead::Controls {
        labels: vec!["button \"More\"".to_owned()],
        after: None,
    };
    assert_eq!(
        (form.patience(), controls.patience()),
        (FORM_ACTIONS, FRUITLESS_ACTIONS)
    );
}
