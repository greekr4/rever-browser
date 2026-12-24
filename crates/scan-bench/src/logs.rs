//! What the scan's CLI sessions cost, read from the logs the CLI writes for them.

use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;

/// What the app says when it refuses a tool call: the user's answer in a chat, and
/// the scan's own rule.
const REFUSED: [&str; 2] = [
    "rejected this tool call",
    "Not allowed in an unattended scan",
];

/// The scan's phases in order; a session's phase is read from its first prompt.
pub const PHASES: &[&str] = &[
    "auth",
    "alt-tenant",
    "discovery",
    "scope-add",
    "worker",
    "explore",
    "second-round",
    "collect",
    "path-probe",
    "probe",
    "escalate",
    "report",
];

/// One CLI session the scan started.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct SessionStat {
    pub phase: &'static str,
    /// Model responses; one response is logged once per content block and counts once.
    pub turns: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub fresh_input_tokens: u64,
    pub secs: f64,
    /// Tool calls it made, of which the ones that came back as errors and as refusals.
    pub calls: u64,
    pub failed_calls: u64,
    pub refused_calls: u64,
    /// Times the model's API refused to answer and the CLI had to retry.
    pub api_errors: u64,
    /// Seconds from a prompt or a tool result to the model's next answer.
    pub model_wait_secs: f64,
    /// Seconds from the model's call to the tool's result.
    pub tool_secs: f64,
    pub model: String,
}

/// Every session of one phase added up.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PhaseTotal {
    pub phase: &'static str,
    pub sessions: usize,
    pub turns: u64,
    pub output_tokens: u64,
    /// Session time added up: several workers run at the same time.
    pub secs: f64,
    pub failed_calls: u64,
    pub refused_calls: u64,
    pub api_errors: u64,
}

/// Which phase a session belongs to, by the prompt that started it.
pub fn phase_of(prompt: &str) -> &'static str {
    let start = |n| start(prompt, n);
    // An API scan's explore worker opens like a page worker and says its purpose next.
    if start(1000).contains("이 페이지가 부르는 API 엔드포인트를 드러내는 것이다")
    {
        "explore"
    // The agents of its second round open the same way.
    } else if start(300).contains("할 일은 하나다") {
        "second-round"
    // A worker told its tab gets another first sentence than one that has to find it.
    } else if start(600).contains("여러 탭이 열려 있다") || start(600).contains("이 페이지다(URL")
    {
        "worker"
    } else if start(60).starts_with("Red Team 단일 엔드포인트") {
        "probe"
    } else if start(40).starts_with("path_probe(") {
        "path-probe"
    } else if start(80).starts_with("finding_list · list_endpoints") {
        "collect"
    } else if start(60).starts_with("지금까지 기록된 finding") {
        "report"
    } else if start(40).starts_with("에스컬레이션 단계") {
        "escalate"
    } else if start(30).starts_with("scope_add(") {
        "scope-add"
    } else if start(30).starts_with("scope_set(") {
        "discovery"
    } else if start(30).starts_with("browser_navigate(") && start(3000).contains("한 단어만") {
        "auth"
    } else if start(3000).contains("ALT_READY") {
        "alt-tenant"
    } else {
        "other"
    }
}

/// The first `n` characters of `text`.
fn start(text: &str, n: usize) -> &str {
    match text.char_indices().nth(n) {
        Some((at, _)) => &text[..at],
        None => text,
    }
}

/// Seconds since an arbitrary origin: two stamps of one session compare.
fn clock(timestamp: &str) -> Option<f64> {
    let number = |text: &str| text.trim_end_matches('Z').parse::<f64>().ok();
    let (date, time) = timestamp.split_once('T')?;
    let mut date = date.split('-');
    let mut time = time.split(':');
    let (year, month, day) = (
        number(date.next()?)?,
        number(date.next()?)?,
        number(date.next()?)?,
    );
    let (hour, minute, second) = (
        number(time.next()?)?,
        number(time.next()?)?,
        number(time.next()?)?,
    );
    let days = year * 366.0 + month * 31.0 + day;
    Some(days * 86_400.0 + (hour * 60.0 + minute) * 60.0 + second)
}

fn text_of(content: &Value) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// One session's cost from its log file, or `None` for a log without a start.
pub fn read_session(text: &str) -> Option<SessionStat> {
    let mut stat = SessionStat::default();
    let mut first = None;
    // The time of the last line that carried one: a prompt, an answer or a tool result.
    let mut last = None;
    let mut seen = HashSet::new();
    for line in text.lines() {
        let Ok(entry) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if entry["isSidechain"] == true {
            continue;
        }
        if entry["type"] == "system" && entry["subtype"] == "api_error" {
            stat.api_errors += 1;
            continue;
        }
        let at = entry["timestamp"].as_str().and_then(clock);
        if let Some(at) = at {
            first.get_or_insert(at);
        }
        // The time since the last line is the model's (before an answer) or the
        // tool's (before a result).
        let since = |tool: bool| match (at, last) {
            (Some(at), Some(last)) if tool == (entry["type"] == "user") => Some(at - last),
            _ => None,
        };
        let message = &entry["message"];
        match entry["type"].as_str() {
            Some("user") if stat.phase.is_empty() && entry["isMeta"] != true => {
                let prompt = message["content"][0]["text"].as_str().unwrap_or_default();
                stat.phase = phase_of(prompt);
            }
            Some("assistant") => {
                // One response is one line per content block: its usage is counted once.
                let id = message["id"].as_str().unwrap_or_default();
                if seen.insert(id.to_owned()) {
                    stat.turns += 1;
                    stat.model_wait_secs += since(false).unwrap_or_default();
                    let model = message["model"].as_str().unwrap_or_default();
                    if stat.turns == 1 {
                        stat.model = model.to_owned();
                    }
                    let usage = &message["usage"];
                    if stat.model != model
                        || id.is_empty()
                        || usage["output_tokens"].as_u64().unwrap_or(0) == 0
                        || (usage["input_tokens"].as_u64().unwrap_or(0) == 0
                            && usage["cache_read_input_tokens"].as_u64().unwrap_or(0) == 0)
                    {
                        stat.model.clear();
                    }
                    for (field, slot) in [
                        ("output_tokens", &mut stat.output_tokens),
                        ("cache_read_input_tokens", &mut stat.cache_read_tokens),
                        ("input_tokens", &mut stat.fresh_input_tokens),
                    ] {
                        *slot += message["usage"][field].as_u64().unwrap_or_default();
                    }
                }
                for part in message["content"].as_array().into_iter().flatten() {
                    if part["type"] == "tool_use" {
                        stat.calls += 1;
                    }
                }
            }
            Some("user") => {
                for part in message["content"].as_array().into_iter().flatten() {
                    if part["type"] != "tool_result" {
                        continue;
                    }
                    if part["is_error"] == true {
                        stat.failed_calls += 1;
                    }
                    if REFUSED
                        .iter()
                        .any(|refusal| text_of(&part["content"]).contains(refusal))
                    {
                        stat.refused_calls += 1;
                    }
                    stat.tool_secs += since(true).unwrap_or_default();
                }
            }
            _ => {}
        }
        last = at.or(last);
    }
    stat.secs = match (first, last) {
        (Some(first), Some(last)) => (last - first).max(0.0),
        _ => 0.0,
    };
    (!stat.phase.is_empty()).then_some(stat)
}

/// The sessions added up per phase, in scan order, with every phase added up last.
pub fn phase_totals(sessions: &[SessionStat]) -> Vec<PhaseTotal> {
    // `None` adds up every phase.
    let total = |phase: Option<&'static str>| {
        let of_phase = |stat: &SessionStat| phase.is_none_or(|phase| stat.phase == phase);
        let sum_by = |measure: fn(&SessionStat) -> u64| {
            sessions
                .iter()
                .filter(|stat| of_phase(stat))
                .map(measure)
                .sum()
        };
        PhaseTotal {
            phase: phase.unwrap_or("total"),
            sessions: sessions.iter().filter(|stat| of_phase(stat)).count(),
            turns: sum_by(|stat| stat.turns),
            output_tokens: sum_by(|stat| stat.output_tokens),
            secs: sessions
                .iter()
                .filter(|stat| of_phase(stat))
                .map(|stat| stat.secs)
                .sum(),
            failed_calls: sum_by(|stat| stat.failed_calls),
            refused_calls: sum_by(|stat| stat.refused_calls),
            api_errors: sum_by(|stat| stat.api_errors),
        }
    };
    let mut totals: Vec<PhaseTotal> = PHASES
        .iter()
        .map(|phase| total(Some(phase)))
        .filter(|total| total.sessions > 0)
        .collect();
    totals.push(total(None));
    totals
}

/// Seconds into the scan at which it entered each phase and at which it ended, read from the
/// `[scan] <secs>s <event>` lines the app prints. The last item is the end.
pub fn timeline(stderr: &str) -> Vec<(f64, String)> {
    stderr
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("[scan] ")?;
            let (secs, event) = rest.split_once('s')?;
            Some((secs.trim().parse::<f64>().ok()?, event.trim().to_owned()))
        })
        .filter(|(_, event)| {
            event.starts_with("phase ") || event.starts_with("done") || event.starts_with("failed")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One logged response, as the CLI writes it: one line per content block, the same
    /// message id and usage on each.
    fn response(id: &str, at: &str, output: u64, part: &str) -> String {
        format!(
            r#"{{"type":"assistant","timestamp":"{at}","message":{{"id":"{id}","model":"m1","usage":{{"output_tokens":{output},"cache_read_input_tokens":10,"input_tokens":2}},"content":[{part}]}}}}"#
        )
    }

    #[test]
    fn a_good_last_turn_cannot_certify_a_mixed_or_unmetered_session() {
        let at = "2026-11-25T08:29:40.000Z";
        let prompt = r#"{"type":"user","message":{"content":[{"text":"browser_navigate(x)"}]}}"#;
        let good = response("b", at, 7, "{}");
        for first in [
            response("a", at, 7, "{}").replace("m1", "m2"),
            response("a", at, 0, "{}"),
        ] {
            let stat = read_session(&format!("{prompt}\n{first}\n{good}")).expect("session");
            assert_ne!(stat.model, "m1");
        }
    }

    #[test]
    fn one_response_logged_per_content_block_counts_once() {
        let text = [
            r#"{"type":"user","timestamp":"2026-11-25T08:29:40.000Z","message":{"role":"user","content":[{"type":"text","text":"browser_navigate(x) … 한 단어만"}]}}"#.to_owned(),
            response("a", "2026-11-25T08:29:41.000Z", 100, r#"{"type":"thinking","thinking":"long"}"#),
            response("a", "2026-11-25T08:29:41.000Z", 100, r#"{"type":"tool_use","name":"Bash","id":"t1"}"#),
            response("b", "2026-11-25T08:29:43.500Z", 50, r#"{"type":"text","text":"PUBLIC"}"#),
        ]
        .join("\n");
        let stat = read_session(&text).expect("a session");
        assert_eq!(stat.turns, 2);
        assert_eq!(stat.output_tokens, 150);
        assert_eq!(stat.cache_read_tokens, 20);
        assert_eq!(stat.calls, 1);
    }

    #[test]
    fn the_time_waited_for_the_model_is_read_between_the_lines() {
        let result = |at: &str, id: &str| {
            format!(
                r#"{{"type":"user","timestamp":"{at}","message":{{"content":[{{"type":"tool_result","tool_use_id":"{id}","content":"ok"}}]}}}}"#
            )
        };
        let text = [
            r#"{"type":"user","timestamp":"2026-11-25T08:29:40.000Z","message":{"content":[{"type":"text","text":"scope_add({ hosts: [] })"}]}}"#.to_owned(),
            response("a", "2026-11-25T08:29:41.000Z", 1, r#"{"type":"tool_use","name":"Bash","id":"t1"}"#),
            result("2026-11-25T08:29:41.500Z", "t1"),
            response("b", "2026-11-25T08:29:45.000Z", 1, r#"{"type":"tool_use","name":"Bash","id":"t2"}"#),
            result("2026-11-25T08:29:45.400Z", "t2"),
            response("c", "2026-11-25T08:29:46.000Z", 1, r#"{"type":"text","text":"0"}"#),
        ]
        .join("\n");
        let stat = read_session(&text).expect("a session");
        let near = |was: f64, expected: f64| (was - expected).abs() < 1e-3;
        assert!(
            near(stat.model_wait_secs, 5.1) && near(stat.tool_secs, 0.9),
            "{} {}",
            stat.model_wait_secs,
            stat.tool_secs
        );
    }

    #[test]
    fn session_time_runs_from_its_first_to_its_last_stamp() {
        let text = [
            r#"{"type":"user","timestamp":"2026-11-25T23:59:57.000Z","message":{"content":[{"type":"text","text":"scope_add({ hosts: [] })"}]}}"#.to_owned(),
            response("a", "2026-11-25T23:59:58.000Z", 1, r#"{"type":"text","text":"x"}"#),
            response("b", "2026-11-26T00:00:03.250Z", 1, r#"{"type":"text","text":"y"}"#),
        ]
        .join("\n");
        let stat = read_session(&text).expect("a session");
        assert_eq!(stat.secs, 6.25);
    }

    #[test]
    fn failed_and_refused_tool_results_are_counted() {
        let result = |id: &str, body: &str, error: bool| {
            format!(
                r#"{{"type":"user","timestamp":"2026-11-25T08:29:44.000Z","message":{{"content":[{{"type":"tool_result","tool_use_id":"{id}","is_error":{error},"content":"{body}"}}]}}}}"#
            )
        };
        let text = [
            r#"{"type":"user","timestamp":"2026-11-25T08:29:40.000Z","message":{"content":[{"type":"text","text":"scope_set({ hosts: [\"a\"] })"}]}}"#.to_owned(),
            result("t1", "The user rejected this tool call.", true),
            result("t2", "Not allowed in an unattended scan. Run a tool as one", true),
            result("t3", "driving a tab by index is not supported", true),
            result("t4", "ok", false),
            result("t5", "ok", false),
        ]
        .join("\n");
        let stat = read_session(&text).expect("a session");
        assert_eq!(
            (stat.calls, stat.failed_calls, stat.refused_calls),
            (0, 3, 2)
        );
    }

    #[test]
    fn api_errors_the_cli_retried_are_counted() {
        let text = [
            r#"{"type":"user","timestamp":"2026-11-25T08:29:40.000Z","message":{"content":[{"type":"text","text":"scope_set({ hosts: [\"a\"] })"}]}}"#.to_owned(),
            r#"{"type":"system","subtype":"api_error","error":{"message":"429","status":429},"retryAttempt":1}"#.to_owned(),
            response("a", "2026-11-25T08:29:41.000Z", 1, r#"{"type":"text","text":"x"}"#),
            r#"{"type":"system","subtype":"api_error","error":{"message":"429","status":429},"retryAttempt":2}"#.to_owned(),
        ]
        .join("\n");
        let stat = read_session(&text).expect("a session");
        assert_eq!(stat.api_errors, 2);
    }

    #[test]
    fn phase_is_read_from_the_prompt_that_started_the_session() {
        assert_eq!(
            phase_of("scope_set({ hosts: [\"x\"] }) 로 범위를"),
            "discovery"
        );
        assert_eq!(phase_of("scope_add({ hosts: [] }) 로"), "scope-add");
        assert_eq!(
            phase_of(
                "탭 t3 이 이 페이지다(URL http://a.test/x). 그 탭만 다룬다. 모든 호출에 \"tab\":\"t3\" 을 넣는다.\n- 목적은 이 페이지가 부르는 API 엔드포인트를 드러내는 것이다."
            ),
            "explore"
        );
        assert_eq!(
            phase_of(
                "탭 t3 이 이 페이지다(URL http://a.test/x). 그 탭만 다룬다. 모든 호출에 \"tab\":\"t3\" 을 넣는다.\n- 할 일은 하나다: 이 페이지의 폼 하나를"
            ),
            "second-round"
        );
        assert_eq!(phase_of("여러 탭이 열려 있다. browser_tabs"), "worker");
        assert_eq!(
            phase_of("탭 t3 이 이 페이지다(URL http://a.test/x)."),
            "worker"
        );
        assert_eq!(phase_of("Red Team 단일 엔드포인트 활성 프로브"), "probe");
        assert_eq!(phase_of("path_probe({ baseUrl: \"x\" }) 를"), "path-probe");
        assert_eq!(
            phase_of("finding_list · list_endpoints · list_requests 로"),
            "collect"
        );
        assert_eq!(phase_of("지금까지 기록된 finding 으로"), "report");
        assert_eq!(phase_of("에스컬레이션 단계 — 확인된"), "escalate");
        assert_eq!(
            phase_of("browser_navigate(\"x\") 후 … 'AUTHED' 한 단어만"),
            "auth"
        );
        assert_eq!(phase_of("… 'ALT_READY' 한 단어만"), "alt-tenant");
        assert_eq!(phase_of("무엇이든"), "other");
    }

    #[test]
    fn a_log_without_a_prompt_is_not_a_session() {
        assert_eq!(read_session("not json\n\n"), None);
    }

    #[test]
    fn totals_are_per_phase_in_scan_order_and_then_everything() {
        let stat = |phase: &'static str, turns: u64, secs: f64| SessionStat {
            phase,
            turns,
            secs,
            output_tokens: turns * 10,
            failed_calls: 1,
            ..SessionStat::default()
        };
        let totals = phase_totals(&[
            stat("report", 3, 10.0),
            stat("worker", 5, 60.0),
            stat("worker", 7, 80.0),
            stat("auth", 4, 20.0),
            stat("other", 9, 90.0),
        ]);
        let names: Vec<_> = totals.iter().map(|total| total.phase).collect();
        assert_eq!(names, ["auth", "worker", "report", "total"]);
        assert_eq!(
            totals[1],
            PhaseTotal {
                phase: "worker",
                sessions: 2,
                turns: 12,
                output_tokens: 120,
                secs: 140.0,
                failed_calls: 2,
                refused_calls: 0,
                api_errors: 0,
            }
        );
        assert_eq!(totals[3].turns, 28);
    }

    #[test]
    fn timeline_keeps_phase_entries_and_the_end_with_their_times() {
        let stderr = "[agent] something else\n[scan] 0.0s phase auth\nnoise\n[scan] 12.3s worker done x\n\
                      [scan] 12.3s phase discovery\n[scan] 90.0s done findings=2 warnings=0\n";
        assert_eq!(
            timeline(stderr),
            [
                (0.0, "phase auth".to_owned()),
                (12.3, "phase discovery".to_owned()),
                (90.0, "done findings=2 warnings=0".to_owned())
            ]
        );
        assert_eq!(timeline("[scan] x phase auth"), []);
    }
}
