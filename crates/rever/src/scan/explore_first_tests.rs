//! A Red Team scan that explores before its page agents: the order of its phases, the
//! fences it takes and gives back, and what the probes get from it.

use rever_core::traffic::{RequestPatch, TrafficStore};

use super::*;

pub(super) const LAB: &str = "http://127.0.0.1:8099/";
const PUBLIC: &str = "https://shop.example.test/";

pub(super) fn page(name: &str) -> String {
    format!("{LAB}{name}")
}

fn call(id: &str, method: &str, url: &str, status: u16) -> CapturedRequest {
    CapturedRequest::from(&StoredRequest {
        url: url.to_owned(),
        method: method.to_owned(),
        status: Some(status),
        request_id: id.to_owned(),
        resource_type: "Fetch".to_owned(),
        ..StoredRequest::default()
    })
}

/// The app's side of a scan without the app: it answers every action at once and
/// writes down what the scan asked for.
pub(super) struct Stage {
    pub(super) scan: ScanRun,
    captured: Vec<CapturedRequest>,
    asked: Vec<String>,
    next_tab: usize,
    /// Whether the app can put the explorers' fences in place.
    fences: bool,
    /// What each probe answers.
    probe: Result<String, String>,
    /// The calls that every reading of the site's scripts names.
    pub(super) named: Vec<NamedCall>,
    /// What each session was asked.
    pub(super) prompts: Vec<String>,
    /// Every tab a page is to load in is gone, and no new one opens.
    pub(super) no_tabs: bool,
}

impl Stage {
    /// A scan whose discovery just named `links`.
    pub(super) fn discovered(mut scan: ScanRun, links: &[String]) -> Self {
        let mut discovery = live_turn(LAB);
        discovery.url = None;
        discovery.job = None;
        discovery.done = true;
        discovery.outcome.final_text = serde_json::to_string(links).unwrap();
        scan.phase = Phase::Discovery;
        scan.turn = Some(discovery);
        Self::of(scan)
    }

    pub(super) fn of(scan: ScanRun) -> Self {
        Self {
            scan,
            captured: Vec::new(),
            asked: Vec::new(),
            next_tab: 1,
            fences: true,
            probe: Ok("{}".to_owned()),
            named: Vec::new(),
            prompts: Vec::new(),
            no_tabs: false,
        }
    }

    /// One pump and the answers to it. No session starts: each worker the scan asks for
    /// is written down and ends at once.
    fn step(&mut self) {
        // The waits of a real scan are over.
        self.scan.pause_until = None;
        if self.scan.phase == Phase::ApiDiscover && !self.asked.is_empty() {
            self.scan.set_links("");
        }
        let before = Instant::now().checked_sub(QUIET_CAP).unwrap();
        if let Some(quiet) = self.scan.quiet.as_mut() {
            quiet.restart(before);
        }
        self.scan.tabs_closed = self.scan.tabs_closed.map(|_| before);
        let started = self.scan.missions.len();
        let prompts = &mut self.prompts;
        let mut spawn = |prompt: &str| {
            prompts.push(prompt.to_owned());
            Err("no session in a test".to_owned())
        };
        let actions = self.scan.pump(&mut spawn, &self.captured);
        let started = self.scan.missions[started..].iter();
        self.asked
            .extend(started.map(|mission| format!("start {mission}")));
        for action in actions {
            match action {
                ScanAction::OpenTab(url) => {
                    self.asked.push(format!("open {}", path_of(&url)));
                    self.scan.tab_opened(&url, Some(self.next_tab));
                    self.next_tab += 1;
                }
                ScanAction::HoldForExplore => {
                    self.asked.push("hold".to_owned());
                    if self.fences {
                        self.scan.share.start();
                    } else {
                        self.scan.set_explore(false, false);
                    }
                }
                ScanAction::ReleaseExploreHold => {
                    self.asked.push("release".to_owned());
                    self.scan.share.stop();
                }
                ScanAction::CloseScanTabs => {
                    self.asked.push("close tabs".to_owned());
                    self.scan.tabs_closed();
                }
                ScanAction::RunProbes(probes) => {
                    let mut endpoints: Vec<String> =
                        probes.iter().map(|probe| probe.endpoint.clone()).collect();
                    endpoints.dedup();
                    self.asked.push(format!("probe {}", endpoints.join(" ")));
                    self.scan
                        .set_probe_outcomes(vec![self.probe.clone(); probes.len()]);
                }
                ScanAction::CollectLinks(tab) => self.scan.links_collected(tab, "[]"),
                ScanAction::AddScopeHosts(hosts) => {
                    self.asked.push(format!("scope {}", hosts.join(" ")));
                }
                ScanAction::KeepCaptures(ids) => {
                    self.asked
                        .push(format!("keep {}", Vec::from_iter(ids).join(" ")));
                }
                ScanAction::LoadInTab(tab, url) => {
                    self.asked.push(format!("load {}", path_of(&url)));
                    if self.no_tabs {
                        self.scan.open_failed = true;
                        self.scan.tab_lost(&url);
                    } else {
                        self.scan.tab_opened(&url, Some(tab));
                    }
                }
                ScanAction::ReadSource => {
                    self.asked.push("read scripts".to_owned());
                    let answers = crate::scan_analysts::Answers {
                        named: self.named.clone(),
                        ..Default::default()
                    };
                    self.scan.analysts_ended("Source analyst", answers);
                }
                ScanAction::PersistFindings(_) | ScanAction::ExportReport => {}
            }
        }
    }

    /// Pump until the scan is in its report.
    pub(super) fn run(&mut self) -> &[String] {
        for _ in 0..60 {
            if self.scan.phase == Phase::Report {
                return &self.asked;
            }
            // The escalation has a session of its own, which ends the test's scan.
            if self.scan.phase == Phase::Failed("could not start a session".to_owned()) {
                return &self.asked;
            }
            self.step();
        }
        panic!(
            "the scan did not end: {:?} {:?}",
            self.scan.phase, self.asked
        );
    }
}

fn red_team(explore: bool) -> ScanRun {
    let mut scan = ScanRun::new(LAB, 8, "full");
    scan.plan_explore(explore, false, None);
    scan
}

#[test]
fn the_explorers_come_first_then_the_probes_then_the_page_agents() {
    let mut stage = Stage::discovered(red_team(true), &[page("cart")]);
    stage.captured = vec![call("r1", "POST", &page("api/order"), 201)];
    assert_eq!(
        stage.run(),
        [
            "keep r1",
            "scope 127.0.0.1:8099",
            "hold",
            "open /",
            "open /cart",
            "start explore",
            "start explore",
            "close tabs",
            "release",
            "scope 127.0.0.1:8099",
            "probe POST http://127.0.0.1:8099/api/order",
            "open /cart",
            "start page",
            // Nothing new for the machine after the page agents.
            "probe ",
            "start path_sweep",
            // What only a model can judge on a write.
            "start probe",
            "start escalate",
        ]
    );
}

#[test]
fn without_exploring_the_scan_keeps_the_order_it_had() {
    let mut stage = Stage::discovered(red_team(false), &[page("cart")]);
    stage.captured = vec![call("r1", "POST", &page("api/order"), 201)];
    assert_eq!(
        stage.run(),
        [
            "scope 127.0.0.1:8099",
            "open /cart",
            "start page",
            "probe POST http://127.0.0.1:8099/api/order",
            "start path_sweep",
            // What only a model can judge on a write.
            "start probe",
            "start escalate",
        ]
    );
}

#[test]
fn the_round_after_the_page_agents_probes_only_what_is_new() {
    let mut stage = Stage::discovered(red_team(true), &[page("cart")]);
    stage.captured = vec![call("r1", "GET", &page("api/orders/1"), 200)];
    while stage.scan.phase != Phase::PagesDue {
        stage.step();
    }
    // Another item of the same endpoint, and one the explorers never reached.
    stage.captured = vec![
        call("r2", "GET", &page("api/orders/2"), 200),
        call("r3", "DELETE", &page("api/orders/2"), 200),
    ];
    stage.asked.clear();
    let asked = stage.run();
    assert!(
        asked.contains(&"probe DELETE http://127.0.0.1:8099/api/orders/2".to_owned()),
        "{asked:?}"
    );
}

#[test]
fn an_endpoint_the_first_round_fired_on_gets_its_model_probe_after_the_page_agents() {
    let mut stage = Stage::discovered(red_team(true), &[page("cart")]);
    stage.captured = vec![call("r1", "GET", &page("api/find?q=1"), 200)];
    stage.probe = Ok(r#"{"vulnerable": true}"#.to_owned());
    let asked = stage.run();
    let at = |what: &str| asked.iter().position(|asked| asked == what);
    assert!(at("start page") < at("start probe"), "{asked:?}");
    assert_eq!(
        asked.iter().filter(|asked| *asked == "start probe").count(),
        1,
        "{asked:?}"
    );
}

#[test]
fn the_explorers_have_their_own_tools_and_the_agents_after_them_the_scans() {
    let mut stage = Stage::discovered(red_team(true), &[page("cart")]);
    assert!(!stage.scan.explores());
    stage.step();
    assert!(stage.scan.explores());
    assert_eq!(stage.scan.explore_tools(), EXPLORE_TOOLS);
    while !stage.asked.iter().any(|asked| asked == "release") {
        assert!(stage.scan.explores(), "{:?}", stage.asked);
        stage.step();
    }
    assert!(!stage.scan.explores());
}

#[test]
fn a_scan_whose_fences_are_not_in_place_goes_on_without_explorers() {
    let mut stage = Stage::discovered(red_team(true), &[page("cart")]);
    stage.fences = false;
    let asked = stage.run();
    assert!(
        !asked.iter().any(|asked| asked == "start explore"),
        "{asked:?}"
    );
    assert!(asked.iter().any(|asked| asked == "release"), "{asked:?}");
    // The order without explorers: the page agents, then the probes.
    let at = |step: &str| asked.iter().position(|asked| asked.starts_with(step));
    assert!(at("start page") < at("probe"), "{asked:?}");
    assert!(at("start page").is_some(), "{asked:?}");
}

#[test]
fn the_answer_of_the_start_decides_what_the_explorers_hold() {
    // A name no other test marks.
    let target = "https://shop.lab-while-exploring.test/";
    let scan = ScanRun::red_team_exploring(target);
    let _lab = lab_hosts_for_test(&[target]);
    assert_eq!(
        (
            scan.holds_fence(),
            scan.explore_tools(),
            scan.target_as_started()
        ),
        (true, EXPLORE_TOOLS_PUBLIC, false)
    );
}

/// An explorer on `url` whose session ended with `error`, on its try number `attempts`.
fn dead(url: &str, attempts: u8, error: &str) -> Turn {
    let mut turn = live_turn(url);
    turn.job = Some(Job {
        attempts,
        ..Job::new(url.to_owned())
    });
    turn.failed = Some(error.to_owned());
    turn.done = true;
    turn
}

/// The scan with its explorers at work, none of them started by the test.
fn exploring(links: &[String]) -> Stage {
    let mut stage = Stage::discovered(red_team(true), links);
    stage.step();
    stage.step();
    assert_eq!(stage.scan.phase, Phase::Workers);
    stage.scan.queue.clear();
    stage
}

#[test]
fn an_explorer_that_dies_gets_one_more_try_and_the_scan_goes_on() {
    let mut stage = exploring(&[page("cart")]);
    stage
        .scan
        .pool
        .push(dead(&page("cart"), 0, "the session ended"));
    stage.asked.clear();
    stage.step();
    stage.step();
    // Its page is explored again. No session starts in a test, so that ends the exploring.
    assert_eq!(stage.asked, ["start explore", "close tabs"]);
    let asked = stage.run();
    assert!(asked.iter().any(|asked| asked == "release"), "{asked:?}");
    assert!(asked.iter().any(|asked| asked == "start page"), "{asked:?}");
}

#[test]
fn explorers_that_all_die_end_the_exploring_and_not_the_scan() {
    let names: Vec<String> = ["a", "b", "c", "d", "e", "f", "g"].map(page).into();
    let mut stage = exploring(&names);
    for name in &names[..3] {
        stage.scan.pool.push(dead(name, 1, "usage limit reached"));
    }
    stage.scan.queue.push_back(Job::new(page("g")));
    stage.scan.queue_page(page("found/on/the/way"));
    stage.asked.clear();
    let warnings = stage.scan.warnings;
    let asked = stage.run();
    assert!(
        !asked.iter().any(|asked| asked == "start explore"),
        "{asked:?}"
    );
    assert!(asked.iter().any(|asked| asked == "release"), "{asked:?}");
    assert_eq!(
        asked.iter().filter(|asked| *asked == "start page").count(),
        names.len()
    );
    assert!(!stage.scan.stop_asked());
    assert!(stage.scan.warnings > warnings);
    // No tile waits for a page nobody opens any more.
    let left = stage.scan.tabs.iter();
    assert_eq!(
        left.filter(|tile| tile.status == TabStatus::Opening)
            .count(),
        0
    );
}

#[test]
fn a_stop_while_the_explorers_tabs_close_says_what_they_did_once() {
    let mut stage = exploring(&[page("cart")]);
    while stage.scan.phase != Phase::ExploreClosing {
        stage.step();
    }
    stage.scan.stop();
    stage.run();
    let said = stage.scan.log.iter();
    assert_eq!(
        said.filter(|line| line.text.starts_with("Explore used"))
            .count(),
        1
    );
}

#[test]
fn the_target_has_one_tile_whatever_spelling_the_discovery_gave_it() {
    let mut stage = Stage::discovered(red_team(true), &["http://127.0.0.1:8099".to_owned()]);
    stage.run();
    assert_eq!(stage.scan.tabs.len(), 1, "{:?}", stage.scan.links);
}

#[test]
fn a_stop_while_the_scan_explores_goes_to_the_report() {
    let mut stage = exploring(&[page("cart")]);
    stage.scan.pool.push(live_turn(&page("cart")));
    stage.scan.stop();
    stage.step();
    assert_eq!(stage.scan.phase, Phase::Report);
    assert!(stage.scan.pool.is_empty());
}

#[test]
fn the_fences_hold_until_the_explorers_tabs_are_closed() {
    let mut stage = exploring(&[page("cart")]);
    stage.asked.clear();
    while stage.scan.phase != Phase::ExploreClosing {
        stage.step();
    }
    // The app has not closed them yet.
    stage.scan.tabs_closed = None;
    stage.step();
    stage.step();
    assert!(!stage.asked.contains(&"release".to_owned()));
    // Closed a moment ago: their last calls are still under way.
    stage.scan.tabs_closed();
    let mut spawn = |_: &str| Err("no session in a test".to_owned());
    assert!(stage.scan.pump(&mut spawn, &[]).is_empty());
    stage.step();
    assert!(stage.asked.contains(&"release".to_owned()));
}

#[test]
fn only_a_full_scan_of_a_target_an_api_scan_may_explore_explores() {
    let explores = |target: &str, intensity: &str, on: bool, confirmed: bool| {
        let mut scan = ScanRun::new(target, 8, intensity);
        scan.plan_explore(on, confirmed, None);
        scan.explore_first
    };
    assert!(explores(LAB, "full", true, false));
    assert!(!explores(LAB, "full", false, false));
    assert!(!explores(LAB, "probe", true, false));
    assert!(!explores(LAB, "readonly", true, false));
    // A public host needs the user's yes.
    assert!(!explores(PUBLIC, "full", true, false));
    assert!(explores(PUBLIC, "full", true, true));
    let mut api = ScanRun::api_scan(LAB, None);
    api.plan_explore(true, false, None);
    assert!(!api.explore_first);
}

#[test]
fn a_red_team_scan_of_a_public_host_holds_writes_only_while_it_explores() {
    let mut scan = ScanRun::new(PUBLIC, 8, "full");
    scan.plan_explore(true, true, None);
    assert!(!scan.holds_fence());
    scan.explore = true;
    assert!(scan.holds_fence());
    assert_eq!(scan.explore_tools(), EXPLORE_TOOLS_PUBLIC);
    scan.explore = false;
    assert!(!scan.holds_fence());
}

#[test]
fn the_explorers_take_the_typed_number_of_pages_with_the_target_first() {
    let mut scan = ScanRun::new(LAB, 8, "full");
    scan.plan_explore(true, false, Some(2));
    let mut stage = Stage::discovered(scan, &[page("a"), page("b"), LAB.to_owned()]);
    stage.step();
    stage.step();
    assert_eq!(
        stage.asked[stage.asked.len() - 2..],
        ["open /".to_owned(), "open /a".to_owned()]
    );
}

#[test]
fn ids_in_a_path_are_one_endpoint_and_the_best_answer_stands_for_it() {
    let site = scope_key(LAB).unwrap();
    let captured = [
        call("r1", "GET", &page("api/orders/1"), 404),
        call("r2", "GET", &page("api/orders/2"), 200),
        call("r3", "GET", &page("api/orders/3/lines/9"), 200),
        call("r4", "GET", &page("api/orders/new"), 200),
        call("r5", "PUT", &page("api/orders/2"), 200),
    ];
    let mut endpoints = api_endpoints(&captured, &site, usize::MAX);
    endpoints.sort();
    assert_eq!(
        endpoints,
        [
            "GET http://127.0.0.1:8099/api/orders/2",
            "GET http://127.0.0.1:8099/api/orders/3/lines/9",
            "GET http://127.0.0.1:8099/api/orders/new",
            "PUT http://127.0.0.1:8099/api/orders/2",
        ]
    );
    assert_eq!(
        Vec::from_iter(captures_to_keep([].iter(), &captured, &site, usize::MAX)),
        ["r2", "r3", "r4", "r5"]
    );
}

#[test]
fn a_form_that_loads_a_page_is_an_endpoint_on_this_computer_only() {
    let endpoints = |target: &str| {
        let captured = ["POST", "GET"].map(|method| {
            let mut request = call("r1", method, &format!("{target}desk"), 200);
            request.resource_type = "Document".to_owned();
            request
        });
        api_endpoints(&captured, &scope_key(target).unwrap(), usize::MAX)
    };
    assert_eq!(endpoints(LAB), [format!("POST {LAB}desk")]);
    assert!(endpoints(PUBLIC).is_empty());
}

#[test]
fn the_finding_of_a_machine_probe_names_its_endpoint_with_ids_folded() {
    let endpoint =
        |check, url: &str| log::machine_finding(check, "post", url, "{}", true, false).endpoint;
    assert_eq!(
        endpoint("sqli", &page("api/orders/7?sort=1")).as_deref(),
        Some("POST /api/orders/:id")
    );
    // The token of the site and the proxy before it are the same on every endpoint.
    assert_eq!(endpoint("jwt", &page("api/orders/7")), None);
}

#[test]
fn an_endpoint_is_probed_again_only_for_a_better_capture() {
    let mut stage = Stage::discovered(red_team(true), &[page("cart")]);
    stage.captured = vec![
        call("r1", "POST", &page("api/coupon"), 400),
        call("r2", "POST", &page("api/order"), 201),
    ];
    while stage.scan.phase != Phase::PagesDue {
        stage.step();
    }
    stage.captured.extend([
        call("r3", "POST", &page("api/coupon"), 200),
        call("r4", "POST", &page("api/order"), 500),
    ]);
    stage.asked.clear();
    let asked = stage.run();
    assert!(
        asked.contains(&"probe POST http://127.0.0.1:8099/api/coupon".to_owned()),
        "{asked:?}"
    );
}

#[test]
fn a_call_held_back_while_exploring_is_not_probed_afterwards() {
    let _serial = crate::intercept::fence_serial();
    let order = format!("{PUBLIC}api/order");
    let probes = |held: bool| {
        rever_scope::fence::acquire_strict_fence();
        if held {
            let reason = rever_scope::fence::FenceReason::Mutation;
            rever_scope::fence::record_fence_block("POST", &order, reason);
        }
        rever_scope::fence::release_strict_fence();
        let mut scan = ScanRun::new(PUBLIC, 8, "full");
        scan.plan_explore(true, true, None);
        let mut stage = Stage::discovered(scan, &[format!("{PUBLIC}cart")]);
        stage.captured = vec![
            call("r1", "POST", &order, 204),
            call("r2", "GET", &format!("{PUBLIC}api/orders"), 200),
        ];
        let asked = stage.run();
        asked.iter().filter(|asked| *asked == "start probe").count()
    };
    let counts = (probes(true), probes(false));
    rever_scope::fence::forget_held();
    assert_eq!(counts, (1, 2));
}

#[test]
fn what_the_first_round_left_out_and_the_second_probed_is_not_reported_as_left_out() {
    let run = |endpoints: usize| {
        let mut stage = Stage::discovered(red_team(true), &[page("cart")]);
        stage.captured = (0..endpoints)
            .map(|n| {
                // Letters only: a digit in the name would be an id.
                let name: String = [n / 26, n % 26]
                    .map(|at| char::from(b'a' + at as u8))
                    .iter()
                    .collect();
                call(&format!("r{n}"), "POST", &page(&format!("api/{name}")), 200)
            })
            .collect();
        stage.run();
        let cuts = stage.scan.cuts.iter();
        cuts.filter(|cut| cut.0 == "scan.cut.endpoints")
            .map(|cut| (cut.1, cut.2))
            .collect::<Vec<_>>()
    };
    assert_eq!(run(150), []);
    assert_eq!(run(230), [(30, 200)]);
}

#[test]
fn the_capture_a_waiting_probe_was_planned_from_is_kept_beside_a_better_one() {
    let site = scope_key(LAB).unwrap();
    let captured = [
        call("r1", "GET", &page("api/orders/1"), 200),
        call("r2", "GET", &page("api/orders/2"), 200),
        call("r3", "GET", &page("api/me"), 200),
    ];
    let waiting = format!("GET {}", page("api/orders/2"));
    let keep = |waiting: Option<&String>, cap| {
        Vec::from_iter(captures_to_keep(waiting.into_iter(), &captured, &site, cap))
    };
    assert_eq!(keep(None, 9), ["r1", "r3"]);
    assert_eq!(keep(Some(&waiting), 9), ["r1", "r2", "r3"]);
    assert_eq!(keep(Some(&waiting), 1), ["r2"]);
}

#[test]
fn the_host_the_target_lands_on_is_asked_for_once_while_a_red_team_scan_explores() {
    let mut stage = Stage::discovered(red_team(true), &[page("cart")]);
    assert_eq!(stage.scan.start_tab_unloaded(), None);
    stage.step();
    stage.step();
    assert_eq!(stage.scan.start_tab_unloaded(), Some(1));
    stage.scan.target_landed(&page("home"));
    assert_eq!(stage.scan.start_tab_unloaded(), None);
}

#[test]
fn a_capture_to_keep_is_said_once() {
    let mut stage = exploring(&[page("cart")]);
    stage.scan.pool.push(live_turn(&page("cart")));
    stage.captured = vec![call("r1", "GET", &page("api/orders/1"), 200)];
    stage.asked.clear();
    stage.step();
    stage.step();
    assert_eq!(stage.asked, ["keep r1"]);
}

/// How many distinct endpoints of a saved capture get a machine probe.
#[derive(Debug, Default, PartialEq)]
struct Reached {
    /// Endpoints the pages called, ids folded.
    called: usize,
    /// Probe jobs and the endpoints in them, with the rules before the exploring phase:
    /// ids not folded, no capture kept.
    jobs_before: usize,
    before: usize,
    after: usize,
}

/// Play the calls of a saved capture into a traffic store and choose the endpoints
/// to probe from what it holds at the end. With it the longest time one look at the
/// store took, which the app spends on its main thread.
fn replay(har: &Value) -> (Reached, Duration) {
    let slowest = std::cell::Cell::new(Duration::ZERO);
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    let entries = har["log"]["entries"].as_array().unwrap();
    let site = entries
        .iter()
        .find_map(|entry| scope_key(entry["request"]["url"].as_str()?))
        .unwrap();
    let is_call = |entry: &Value| {
        let headers = entry["request"]["headers"].as_array();
        let names = |name: &str, value: &str| {
            headers.into_iter().flatten().any(|header| {
                text(&header["name"]).eq_ignore_ascii_case(name) && text(&header["value"]) == value
            })
        };
        let mime = text(&entry["response"]["content"]["mimeType"]);
        names("sec-fetch-dest", "empty") || mime.contains("json")
    };
    let play = |keeps: bool| {
        let mut store = TrafficStore::default();
        let captures = |store: &TrafficStore| -> Vec<CapturedRequest> {
            store
                .live_snapshot()
                .iter()
                .map(|request| CapturedRequest::from(&**request))
                .collect()
        };
        for (at, entry) in entries.iter().enumerate() {
            store.upsert(
                RequestPatch {
                    request_id: format!("r{at}"),
                    url: entry["request"]["url"].as_str().map(str::to_owned),
                    method: entry["request"]["method"].as_str().map(str::to_owned),
                    resource_type: Some(if is_call(entry) { "Fetch" } else { "Other" }.to_owned()),
                    status: entry["response"]["status"]
                        .as_u64()
                        .map(|status| status as u16),
                    ..RequestPatch::default()
                },
                at as u64,
            );
            // The scan looks at the store about once a second.
            if keeps && at % 20 == 0 {
                let captured = captures(&store);
                let started = Instant::now();
                let keep = captures_to_keep([].iter(), &captured, &site, MAX_KEPT);
                slowest.set(slowest.get().max(started.elapsed()));
                store.keep(keep);
            }
        }
        captures(&store)
    };
    let distinct = |endpoints: &[String]| {
        endpoints
            .iter()
            .map(|endpoint| endpoint_id(endpoint))
            .collect::<std::collections::HashSet<_>>()
            .len()
    };
    // Every call, whatever the store holds.
    let all: Vec<CapturedRequest> = entries
        .iter()
        .filter(|entry| is_call(entry))
        .map(|entry| {
            call(
                "r",
                entry["request"]["method"].as_str().unwrap_or("GET"),
                &text(&entry["request"]["url"]),
                entry["response"]["status"].as_u64().unwrap_or(0) as u16,
            )
        })
        .collect();
    // The rule before: one job per raw path, input first, cut at the cap.
    let mut jobs: Vec<String> = Vec::new();
    let held = play(false);
    let mut paths = std::collections::BTreeMap::<String, Vec<CapturedRequest>>::new();
    for request in held {
        paths
            .entry(path_of(&request.url))
            .or_default()
            .push(request);
    }
    for requests in paths.values() {
        jobs.extend(api_endpoints(requests, &site, usize::MAX));
    }
    jobs.sort_by_key(|endpoint| endpoint.starts_with("GET ") && !endpoint.contains('?'));
    let jobs_before = jobs.len();
    jobs.truncate(MACHINE_PROBE_CAP);
    let reached = Reached {
        called: distinct(&api_endpoints(&all, &site, usize::MAX)),
        jobs_before,
        before: distinct(&jobs),
        after: distinct(&api_endpoints(&play(true), &site, MACHINE_PROBE_CAP)),
    };
    (reached, slowest.get())
}

#[test]
fn a_replayed_capture_longer_than_the_store_still_gets_every_endpoint_probed() {
    let entry = |method: &str, path: &str, json: bool| {
        json!({
            "request": { "method": method, "url": page(path), "headers": [] },
            "response": {
                "status": 200,
                "content": { "mimeType": if json { "application/json" } else { "image/png" } },
            },
        })
    };
    // Two calls of the first page, a list of 150 items, and 600 pictures.
    let mut entries = vec![
        entry("POST", "api/login", true),
        entry("GET", "api/me", true),
    ];
    entries.extend((0..600).map(|n| entry("GET", &format!("img/{n}.png"), false)));
    entries.extend((0..150).map(|n| entry("PUT", &format!("api/items/{n}"), true)));
    entries.push(entry("GET", "api/late", true));
    let (reached, _) = replay(&json!({ "log": { "entries": entries } }));
    assert_eq!(
        reached,
        Reached {
            called: 4,
            jobs_before: 151,
            before: 1,
            after: 4,
        }
    );
}

/// `REVER_REPLAY_DIR=<folder of .har files> cargo test replay_of_saved -- --ignored --nocapture`
#[test]
#[ignore = "needs saved captures"]
fn replay_of_saved_captures() {
    let folder = std::env::var("REVER_REPLAY_DIR").expect("REVER_REPLAY_DIR names the captures");
    let mut files: Vec<PathBuf> = std::fs::read_dir(folder)
        .unwrap()
        .map(|file| file.unwrap().path())
        .filter(|path| path.extension().is_some_and(|kind| kind == "har"))
        .collect();
    files.sort();
    for file in files {
        let har = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        println!("{} {:?}", file.file_stem().unwrap().display(), replay(&har));
    }
}
