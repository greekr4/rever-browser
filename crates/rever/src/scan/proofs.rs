//! What the scan does with the findings it has: a session that works on an endpoint is told
//! what is recorded there already. At the end one session says which of the findings are one
//! weakness, and what nobody has proven gets a session of its own that does nothing else.

use std::collections::HashMap;
use std::sync::Arc;

use rever_scope::fence::is_read;
use rever_scope::findings_dedupe::DedupableFinding;
use rever_tools_redteam::findings::{
    Finding, ReportBucket, doubtful, merge_reported, report_bucket, reported,
};
use rever_tools_redteam::weakness::{Place, kinds, means};

use super::book::Call;
use super::endpoints::{CapturedRequest, capture_note};
use super::probes::rank;
use super::prompts::{
    calls_prompt, compare_prompt, path_probe_prompt, prove_prompt, second_user_prompt,
    throwaway_pass,
};
use super::{Job, LineKind, ScanRun};

/// Reads the findings of a scan as they are stored now.
pub(super) type ReadFindings = Arc<dyn Fn() -> Vec<Finding> + Send + Sync>;

/// Findings that get a session of their own at most.
const PROOFS: usize = 12;
/// Findings a session is told of at most, and letters of the text of one.
const TOLD: usize = 8;
const TEXT: usize = 1_500;
/// Pairs of findings that one session looks at, and letters of the text of each of them.
const PAIRS: usize = 20;
const PAIR_TEXT: usize = 500;

/// Kinds where what a check of the machine saw is a sign of more: a sum the server worked out,
/// and not yet a row or a file.
const GOES_FURTHER: [&str; 9] = [
    "cmdi",
    "deserialization",
    "lfi",
    "nosqli",
    "pathwrite",
    "sqli",
    "ssrf",
    "ssti",
    "xxe",
];

/// The one thing a session is there for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Task {
    /// Looks at these calls of the site ([`super::book`]). The others have other sessions.
    Calls {
        calls: Vec<Call>,
        others: Vec<String>,
    },
    /// Makes a second user of the site for the checks of an owner.
    SecondUser,
    /// Looks for paths that nobody links. These are the calls of the site by their names.
    Paths(Vec<String>),
    /// Proves the finding with this text.
    Prove(String),
    /// Says which of these pairs are one weakness.
    Compare(String),
}

impl Task {
    /// Its name in the log of the scan.
    pub(super) fn name(&self) -> &'static str {
        match self {
            Self::Calls { .. } => "calls",
            Self::Prove(_) => "proof",
            Self::SecondUser => "second_user",
            Self::Paths(_) => "path_sweep",
            Self::Compare(_) => "compare",
        }
    }
}

impl ScanRun {
    /// Where the scan reads its findings from.
    pub fn read_findings_with(&mut self, read: impl Fn() -> Vec<Finding> + Send + Sync + 'static) {
        self.read_findings = Some(Arc::new(read));
    }

    /// What is recorded at `endpoint` (`METHOD URL`) already, for the prompt of its session.
    /// Empty when nothing is: a session cannot see what the ones before it recorded.
    pub(super) fn recorded_at(&self, endpoint: &str) -> String {
        let Some(read) = &self.read_findings else {
            return String::new();
        };
        let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
        let here = merge_reported(reported(&read())).merged;
        let here = here
            .iter()
            .filter(|f| f.category != "endpoint")
            .filter(|f| Place::of(f).is_some_and(|place| place.has(method, url)));
        let lines: Vec<String> = here
            .take(TOLD)
            .map(|f| {
                format!(
                    "- #{} {} ({}, {})",
                    f.id,
                    one_line(&f.title),
                    f.severity,
                    f.status
                )
            })
            .collect();
        if lines.is_empty() {
            return String::new();
        }
        format!(
            "이 엔드포인트에 이미 기록된 발견이다. 같은 약점은 새로 기록하지 않는다. candidate 인 것의 효과를 보면 finding_update 로 그 기록에 증명을 더한다.\n{}\n",
            lines.join("\n")
        )
    }

    /// The endpoints that the findings of the scan name with their method.
    pub(super) fn found_at(&self) -> Vec<Place> {
        let read = self.read_findings.as_ref();
        let mut found = read.map(|read| reported(&read())).unwrap_or_default();
        found.retain(|f| f.category != "endpoint");
        let places = found.iter().filter_map(Place::of);
        places.filter(Place::is_named).collect()
    }

    /// Whether somebody has proven a weakness of the kind `check` at `endpoint`.
    pub(super) fn is_proven(&self, endpoint: &str, check: &str) -> bool {
        let Some(read) = &self.read_findings else {
            return false;
        };
        let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
        reported(&read()).iter().any(|f| {
            report_bucket(&f.category, &f.severity, &f.status) == ReportBucket::Confirmed
                && Place::of(f).is_some_and(|place| place.has(method, url))
                && kinds(f).iter().any(|kind| means(kind, check))
        })
    }

    /// Queues the session that says which findings are one weakness. Whether there is one to
    /// ask about. It happens once in a scan.
    pub(super) fn queue_pairs(&mut self) -> bool {
        if self.pairs_queued || self.intensity != "full" {
            return false;
        }
        self.pairs_queued = true;
        let Some(read) = &self.read_findings else {
            return false;
        };
        let mut all = merge_reported(reported(&read())).merged;
        all.retain(|f| report_bucket(&f.category, &f.severity, &f.status) != ReportBucket::Recon);
        let text = |f: &DedupableFinding| {
            let body: String = one_line(&f.body).chars().take(PAIR_TEXT).collect();
            format!(
                "#{} {} ({}, {}): {body}",
                f.id,
                one_line(&f.title),
                f.severity,
                f.status
            )
        };
        let pairs: Vec<String> = doubtful(&all)
            .into_iter()
            .take(PAIRS)
            .filter_map(|(one, other)| all.get(one).zip(all.get(other)))
            .enumerate()
            .map(|(at, (one, other))| format!("쌍 {}\n- {}\n- {}", at + 1, text(one), text(other)))
            .collect();
        if pairs.is_empty() {
            return false;
        }
        let line = format!("Comparing {} pair(s) of findings", pairs.len());
        self.log(LineKind::Phase, line, None);
        self.trace("phase compare");
        let mut job = Job::new(format!("GET {}", self.target));
        job.task = Some(Task::Compare(pairs.join("\n")));
        self.queue.push_back(job);
        true
    }

    /// Queues a session for each finding that nobody has proven yet, the worst first. Whether
    /// there is one. It happens once in a scan, and on a real site only for what is read.
    pub(super) fn queue_proofs(&mut self) -> bool {
        if self.proofs_queued || self.intensity != "full" || !self.aggressive {
            return false;
        }
        self.proofs_queued = true;
        let Some(read) = &self.read_findings else {
            return false;
        };
        let mut open = merge_reported(reported(&read())).merged;
        open.retain(|f| {
            report_bucket(&f.category, &f.severity, &f.status) == ReportBucket::Candidate
                && claimed(f) >= rank("medium")
                && (self.disposable() || is_read(method_of(&f.title)))
        });
        open.sort_by_key(|f| std::cmp::Reverse(claimed(f)));
        // The same sign of one check at many endpoints is one question.
        let mut signs: HashMap<String, usize> = HashMap::new();
        open.retain(|f| {
            let Some(check) = f.extra.get("machineCheck").and_then(|check| check.as_str()) else {
                return true;
            };
            // A session tried it, and what it saw stands in the finding.
            if f.extra
                .get("disputed")
                .is_some_and(|disputed| *disputed == true)
            {
                return false;
            }
            let asked = signs.entry(check.to_owned()).or_default();
            *asked += 1;
            *asked <= super::SAME_SIGN
        });
        self.cut("scan.cut.proofs", open.len(), PROOFS);
        open.truncate(PROOFS);
        if open.is_empty() {
            return false;
        }
        self.log(
            LineKind::Phase,
            format!("Proving {} finding(s)", open.len()),
            None,
        );
        self.trace("phase prove");
        for f in open {
            let field = |key: &str| f.extra.get(key).and_then(|value| value.as_str());
            let url = field("url").unwrap_or(&self.target);
            let mut job = Job::new(format!("{} {url}", method_of(&f.title)));
            let body: String = f.body.chars().take(TEXT).collect();
            job.task = Some(Task::Prove(format!(
                "기록 #{} {}\n{body}\n재현: {}",
                f.id,
                one_line(&f.title),
                one_line(field("reproCommand").unwrap_or_default())
            )));
            self.queue.push_back(job);
        }
        true
    }

    /// Whether the last session of a scan, which shows how far a weakness goes, has something to
    /// do. A session that has calls shows the effect of what it records, so there only what the
    /// machine alone has found is left.
    pub(super) fn impact_is_open(&self) -> bool {
        let Some(read) = self.read_findings.as_ref().filter(|_| self.by_calls()) else {
            return true;
        };
        merge_reported(reported(&read())).merged.iter().any(|f| {
            f.title.starts_with("Machine probe")
                && claimed(f) >= rank("high")
                && kinds(f).iter().any(|kind| GOES_FURTHER.contains(kind))
        })
    }

    /// The prompt of a session that does `task`, which is about `endpoint` (`METHOD URL`, or
    /// the page in its `tab`).
    pub(super) fn task_prompt(
        &self,
        endpoint: &str,
        tab: Option<usize>,
        task: &Task,
        captured: &[CapturedRequest],
    ) -> String {
        let proof = match task {
            Task::Calls { calls, others } => {
                let calls = calls.iter();
                let calls = calls.map(|call| (call.line.as_str(), call.sample.as_str()));
                let calls: Vec<(&str, &str)> = calls.collect();
                return calls_prompt(tab, endpoint, &calls, others, self.disposable());
            }
            Task::Prove(proof) => proof,
            Task::Compare(pairs) => return compare_prompt(pairs),
            Task::Paths(known) => return path_probe_prompt(&self.origin(), &self.site(), known),
            Task::SecondUser => {
                return second_user_prompt(&self.origin(), &self.second_user, &throwaway_pass());
            }
        };
        // Where the checks may go, only what may be sent again is named.
        let replayable = self.replayable(captured);
        let captured = match self.checks_at(endpoint, &replayable) {
            true => &*replayable,
            false => captured,
        };
        let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
        let captures = capture_note(method, url, captured);
        prove_prompt(proof, &captures, &self.level_for(endpoint, captured))
    }
}

/// How bad a finding is when it is so.
fn claimed(f: &DedupableFinding) -> Option<usize> {
    let claimed = f
        .extra
        .get("claimedSeverity")
        .and_then(|claimed| claimed.as_str());
    rank(claimed.unwrap_or(&f.severity))
}

/// The method of the endpoint in a title.
fn method_of(title: &str) -> &str {
    let mut words = title.split(|c: char| !c.is_ascii_alphanumeric());
    let method = |word: &&str| ["GET", "POST", "PUT", "PATCH", "DELETE"].contains(word);
    words.find(method).unwrap_or("GET")
}

/// Text of the site in one line of a prompt.
fn one_line(text: &str) -> String {
    text.replace(|c: char| c.is_control(), " ")
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::Phase;
    use super::*;

    const HOST: &str = "http://127.0.0.1:8099";

    fn finding(id: &str, title: &str, severity: &str, status: &str, path: &str) -> Finding {
        let row = json!({
            "id": id, "title": title, "severity": severity, "status": status, "category": "vuln",
            "body": format!("text of {id}"), "tags": [], "evidenceIds": [],
            "reproCommand": format!("curl {id}"), "url": format!("{HOST}{path}"),
            "origin": "localhost:8099", "createdAt": 5
        });
        let Value::Object(row) = row else {
            unreachable!()
        };
        Finding(row)
    }

    fn scan() -> ScanRun {
        let mut scan = ScanRun::new(HOST, 4, "full");
        let mut list = vec![
            finding(
                "low",
                "GET /hives/{id}: no cache header",
                "low",
                "candidate",
                "/hives/7",
            ),
            finding(
                "mid",
                "POST /gate: 시도 제한 없음",
                "medium",
                "candidate",
                "/gate",
            ),
            finding(
                "done",
                "GET /hives/{id}: IDOR",
                "high",
                "validated",
                "/hives/7",
            ),
            finding(
                "odd",
                "GET /hives/{id}: 이웃의 벌통이 보임",
                "high",
                "validated",
                "/hives/7",
            ),
            finding(
                "top",
                "GET /search?q=: SQL injection",
                "critical",
                "candidate",
                "/search?q=a",
            ),
            // The same weakness once more: one session is enough.
            finding(
                "again",
                "GET /search?q=: SQLi",
                "high",
                "candidate",
                "/search?q=b",
            ),
        ];
        list.push(Finding(
            json!({
                "id": "map", "title": "GET /hives/{id}: hives", "category": "endpoint",
                "severity": "info", "status": "candidate", "origin": "localhost:8099"
            })
            .as_object()
            .unwrap()
            .clone(),
        ));
        scan.read_findings_with(move || list.clone());
        scan
    }

    #[test]
    fn a_session_is_told_what_is_recorded_at_its_endpoint() {
        let told = scan().recorded_at(&format!("GET {HOST}/hives/9"));
        assert!(
            told.contains("#done GET /hives/{id}: IDOR (high, validated)"),
            "{told}"
        );
        assert!(told.contains("#low "), "{told}");
        for other in ["#map", "#mid", "#top"] {
            assert!(!told.contains(other), "{other}: {told}");
        }
        assert_eq!(scan().recorded_at(&format!("PUT {HOST}/hives/9")), "");
        assert_eq!(ScanRun::new(HOST, 4, "full").recorded_at("GET /"), "");
    }

    /// The last sessions of a scan prove what nobody has proven, and then it goes on.
    #[test]
    fn what_is_not_proven_gets_a_session_of_its_own_before_the_scan_ends() {
        let mut scan = scan();
        scan.phase = Phase::ProbeWorkers;
        let mut prompts = Vec::new();
        for _ in 0..4 {
            scan.pump(
                &mut |prompt| {
                    prompts.push(prompt.to_owned());
                    Err("no session".to_owned())
                },
                &[],
            );
        }
        let proofs: Vec<&String> = prompts
            .iter()
            .filter(|p| p.contains("증명 워커다"))
            .collect();
        assert_eq!(proofs.len(), 2, "{prompts:#?}");
        assert!(proofs[0].contains("curl top") || proofs[0].contains("curl again"));
        assert!(proofs[0].contains("finding_update({id, evidenceIds, shows})"));
        assert!(proofs[1].contains("기록 #mid") && proofs[1].contains("text of mid"));
        assert!(!scan.running() || scan.phase != Phase::ProbeWorkers);
        assert!(!scan.queue_proofs() && !scan.queue_pairs());
        // Before that one session says whether two of them are one weakness.
        let compare = prompts
            .iter()
            .position(|p| p.contains("정리 워커다"))
            .unwrap();
        let pairs = &prompts[compare];
        assert!(
            pairs.contains("#done ") && pairs.contains("#odd "),
            "{pairs}"
        );
        assert!(
            !pairs.contains("#mid ") && !pairs.contains("쌍 4"),
            "{pairs}"
        );
        let first = prompts.iter().position(|p| p.contains("증명 워커다"));
        assert!(Some(compare) < first);

        // A scan by pages has a last session, and one by calls when the machine alone found
        // something that goes further.
        assert!(scan.impact_is_open());
        scan.read_site_with(super::super::named::Site::default);
        assert!(!scan.impact_is_open());
        let alone = finding(
            "alone",
            "Machine probe confirmed: sqli in q (GET /search)",
            "critical",
            "validated",
            "/search?q=a",
        );
        scan.read_findings_with(move || vec![alone.clone()]);
        assert!(scan.impact_is_open());

        let mut looks = ScanRun::new(HOST, 4, "readonly");
        looks.read_findings_with(Vec::new);
        assert!(!looks.queue_proofs() && !looks.queue_pairs());
    }
}
