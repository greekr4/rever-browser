//! A scan of a site the user proved is theirs ([`is_own_site`]): what the one question
//! before its start opens for that scan, and what the scan then sent there.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use rever_core::address::normalize_address;
use rever_core::traffic::{Headers, LetGo, StoredRequest};
use rever_scan_report::Table;
use rever_scope::fence::{
    self, OwnSiteScan, OwnWrite, ToolWrite, is_loopback_host, is_read, is_verified_owned_host,
};
use rever_scope::own_send;
use rever_scope::owned::owned_key;
use rever_ui_kit::i18n::Lang;
use serde_json::{Map, Value};

use super::endpoints::{captures_of, path_of};
use super::novelty;
use super::prompts::{
    FORM_RULE, LEAD_FIELDS, LEAD_FILLS, LEAD_SEND_RULE, LEAD_VALUES, SEND_RULE, escalate_prompt,
    level_line,
};
use super::{
    CapturedRequest, Job, LineKind, PROBE_CAP, ScanPurpose, ScanRun, holds_write_fence,
    orchestrator_intensity,
};

/// The most requests of one kind to one address the report lists.
const SENT_PER_ADDRESS: usize = fence::WRITES_PER_ADDRESS;
/// The most requests the report lists.
const SENT_ROWS: usize = 500;
/// The most writes the log names that the checks leave out.
const LEFT_OUT_LINES: usize = 20;
/// The longest id of an answer the report shows.
const ID_CHARS: usize = 64;

/// Whether the user proved that the host of `target` is theirs. It is a real site, so a
/// scan asks once before it sends what changes it. Loopback needs no question.
pub fn is_own_site(target: &str) -> bool {
    let address = normalize_address(target);
    !is_loopback_host(&address) && is_verified_owned_host(&address)
}

/// Whether `target` is a real site: a public host, or one the user proved. A scan's workers
/// stay on it and see no other site of the capture, whatever the user's answer was.
pub fn is_real_site(target: &str) -> bool {
    holds_write_fence(target) || is_own_site(target)
}

/// Whether a Red Team scan of `target` asks before its start: only the full level has
/// the active checks the question is about.
pub fn asks_for_checks(intensity: &str, target: &str) -> bool {
    orchestrator_intensity(intensity) == "full" && is_own_site(target)
}

/// Whether the user's `answer` lets an API scan explore `target`. `None`: nobody was
/// asked. On the user's own site the question is about the forms, so a no explores too,
/// with the writes held ([`ScanRun::holds_fence`]).
pub fn explore_confirmed(target: &str, answer: Option<bool>) -> bool {
    answer.is_some_and(|yes| yes || is_own_site(target))
}

/// The text that marks what this scan writes: `rever test 7f3a`.
fn new_mark() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let noise = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |at| at.as_micros() & 0xffff);
    format!("rever test {noise:04x}")
}

impl ScanRun {
    /// The user said yes to the question about their own site, for this scan only. A Red
    /// Team scan runs its active checks there, and an API scan sends forms. On any other
    /// target a yes changes nothing here, and neither does one to a scan that asks no
    /// question: a Red Team scan below its full level and an API scan that does not explore.
    pub fn allow_own_site(&mut self) {
        let asked = match self.purpose {
            ScanPurpose::RedTeam => self.intensity == "full",
            ScanPurpose::ApiScan => self.explores(),
        };
        if !is_own_site(&self.target) || !asked {
            return;
        }
        self.own_mark = Some(new_mark());
        if self.purpose == ScanPurpose::RedTeam {
            self.aggressive = true;
        }
    }

    /// Whether the user said yes to what this scan sends to their own site.
    pub fn has_own_yes(&self) -> bool {
        self.own_mark.is_some()
    }

    /// Whether the scan is of the user's own site and has no yes to change it.
    pub(super) fn holds_own_site(&self) -> bool {
        self.own_mark.is_none() && is_own_site(&self.target)
    }

    /// What the scan may do on the hosts the user proved: its writes go to the one the
    /// question was about, after a yes.
    pub fn own_site_rule(&self) -> OwnSiteScan {
        match &self.own_mark {
            Some(_) => OwnSiteScan::Forms(normalize_address(&self.target)),
            None => OwnSiteScan::Held,
        }
    }

    /// Whether `url` is on the host the user said yes about, its port included. Another
    /// host they proved is none: the question did not name it.
    fn asked_about(&self, url: &str) -> bool {
        is_verified_owned_host(url) && self.own_site_rule().sends_to(url)
    }

    /// Whether `call` (`POST /api/orders`) is one that a yes to forms on the user's own
    /// site does not cover: the request hook holds it, so no agent is sent to set it off.
    /// A call whose method the script does not say is judged as a write.
    pub(super) fn beyond_the_yes(&self, call: &str) -> bool {
        let (method, path) = call.split_once(' ').unwrap_or(("POST", call));
        let of_scan = fence::Sender {
            scan: true,
            page_request: true,
            websocket: false,
        };
        let held = |url: url::Url| {
            fence::beyond_a_yes(method, url.as_str()).is_some()
                || !is_read(method) && fence::takes_many_operations(url.as_str())
                // What the hook itself says: it holds the user's other hosts too.
                || fence::own_site_hold_reason(method, url.as_str(), None, of_scan).is_some()
        };
        self.own_mark.is_some()
            && url::Url::parse(&normalize_address(&self.target))
                .and_then(|target| target.join(path))
                .is_ok_and(held)
    }

    /// Whether the scan may do anything to its target: on loopback, never on a real site.
    pub(super) fn disposable(&self) -> bool {
        self.aggressive && self.own_mark.is_none()
    }

    /// Whether the active checks may go to `endpoint` (`GET https://...`). On the user's
    /// own site that is the host they said yes about, and not the rest of its domain. They
    /// send a request many times over, so one that deletes, signs out, pays or reaches
    /// people is left out, and so is a write that is not [`Self::repeatable`].
    pub(super) fn checks_at(&self, endpoint: &str, captured: &[CapturedRequest]) -> bool {
        if self.own_mark.is_none() {
            return self.aggressive;
        }
        let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
        let repeats = || {
            is_read(method)
                || captures_of(method, url, captured)
                    .into_iter()
                    .any(|request| self.repeatable(request))
        };
        self.aggressive
            && self.asked_about(url)
            && fence::beyond_a_yes(method, url).is_none()
            && repeats()
    }

    /// Whether the checks may send the write `request` again: a page of this scan sent it,
    /// and its operation is known and harmless.
    fn repeatable(&self, request: &CapturedRequest) -> bool {
        let body = request.body.as_deref();
        self.has_tab(request.tab_id)
            && own_send::known_and_harmless(&request.url, request.server_action, body)
    }

    /// The `captured` requests the machine checks may start from. On the user's own site
    /// a write is one of them only when it is [`Self::repeatable`].
    pub(super) fn replayable<'a>(
        &self,
        captured: &'a [CapturedRequest],
    ) -> Cow<'a, [CapturedRequest]> {
        if self.own_mark.is_none() {
            return Cow::Borrowed(captured);
        }
        captured
            .iter()
            .filter(|request| is_read(&request.method) || self.repeatable(request))
            .cloned()
            .collect()
    }

    /// Say which writes of this scan the checks leave out ([`Self::checks_at`]): the log
    /// names them, and the report has their number.
    pub(super) fn note_left_out(&mut self, captured: &[CapturedRequest]) {
        let left_out: BTreeSet<String> = captured
            .iter()
            .filter(|request| {
                !is_read(&request.method)
                    && self.asked_about(&request.url)
                    && self.has_tab(request.tab_id)
                    && (fence::beyond_a_yes(&request.method, &request.url).is_some()
                        || !self.repeatable(request))
            })
            .map(call_name)
            .collect();
        for call in left_out.iter().take(LEFT_OUT_LINES) {
            let line = Lang::En.t("scan.log.ownLeftOut").replace("{call}", call);
            self.log(LineKind::Phase, line, None);
        }
        self.cut("scan.cut.ownWrites", left_out.len(), 0);
    }

    /// The level a probe worker of `endpoint` works at.
    pub(super) fn level_for(&self, endpoint: &str, captured: &[CapturedRequest]) -> String {
        let checks = self.checks_at(endpoint, captured);
        if checks && self.own_mark.is_some() {
            return OWN_LEVEL.to_owned();
        }
        level_line(&self.intensity, checks)
    }

    pub(super) fn escalation(&self) -> String {
        if self.own_mark.is_some() {
            own_escalate_prompt(&self.target)
        } else {
            escalate_prompt()
        }
    }

    /// The endpoints the machine runs its checks on ([`Self::checks_at`]). The others are
    /// queued for model workers, as in a scan without the yes.
    pub(super) fn queue_unproven(
        &mut self,
        endpoints: Vec<String>,
        captured: &[CapturedRequest],
    ) -> Vec<String> {
        let (proven, mut others): (Vec<_>, Vec<_>) = endpoints
            .into_iter()
            .partition(|endpoint| self.checks_at(endpoint, captured));
        self.cut("scan.cut.endpoints", others.len(), PROBE_CAP);
        others.truncate(PROBE_CAP);
        self.queue.extend(others.into_iter().map(Job::new));
        proven
    }

    /// The `prompt` of an explore worker, or of an agent of the second round, with the
    /// rules for forms this scan has.
    pub(super) fn with_forms(&self, prompt: String) -> String {
        let Some(mark) = &self.own_mark else {
            return prompt;
        };
        let form_rule = own_form_rule(mark);
        // A lead is what nobody sent, whatever was pressed on another page.
        let lead_rule = OWN_SEND_RULE.replace(SENT_BEFORE, "");
        prompt
            .replace(SEND_RULE, OWN_SEND_RULE)
            .replace(FORM_RULE, &form_rule)
            .replace(LEAD_FIELDS, "빈 칸을")
            .replace(LEAD_VALUES, "값은 아래의 폼 규칙대로 넣는다.")
            .replace(LEAD_FILLS, "아래의 폼 규칙대로 채워 보낸다.")
            .replace(LEAD_SEND_RULE, &format!("- {lead_rule}\n{form_rule}"))
    }

    /// The log line of a scan that sends forms.
    pub(super) fn forms_line(&self) -> Option<String> {
        let mark = self.own_mark.as_ref()?;
        Some(Lang::En.t("scan.log.formsSent").replace("{mark}", mark))
    }

    /// Say once in the log that a page of this scan, in `tab`, calls another host the user
    /// proved: this scan holds back there, and one of its own may not.
    pub fn note_own_host(&mut self, tab: Option<u64>, url: &str) {
        if is_loopback_host(url) || !is_verified_owned_host(url) || !self.has_tab(tab) {
            return;
        }
        let host = owned_key(url);
        if host != owned_key(&normalize_address(&self.target)) {
            let line = Lang::En.t("scan.log.ownOther");
            self.log_once(line.replace("{host}", &host.unwrap_or_default()));
        }
    }

    fn log_once(&mut self, line: String) {
        if self.own_notes.insert(line.clone()) {
            self.log(LineKind::Phase, line, None);
        }
    }

    fn has_tab(&self, tab: Option<u64>) -> bool {
        tab.is_some_and(|tab| self.capture.lock().unwrap().tabs.contains(&tab))
    }

    /// Take the writes the request hook let go to the user's own site since the last call,
    /// and what the tools of a Red Team scan sent there. The capture has a request only once
    /// its answer begins.
    pub fn take_own_writes(&mut self) {
        if self.own_mark.is_some() {
            self.sent.writes.extend(fence::take_own_writes());
            (self.sent.by_tools, self.sent.by_tools_more) = fence::tool_writes();
        }
    }

    /// Keep `row` for the report when a page of this scan sent it to the user's own site
    /// and it may have changed something there.
    pub fn note_sent(&mut self, row: &StoredRequest) {
        // One a rule let go tells what it carries when the engine reports it.
        // The body last: this runs for every row at every look.
        if matches!(row.let_go, LetGo::OnItsWay(_))
            || row.started_at < self.started_ms
            || is_read(&row.method)
            || !self.asked_about(&row.url)
            || row
                .request_text()
                .is_some_and(|body| own_send::is_graphql_query(&body))
        {
            return;
        }
        let held = row.kept_back();
        if held && fence::takes_many_operations(&row.url) {
            self.log_once(Lang::En.t("scan.log.ownOperations").to_owned());
        }
        let of_scan = match row.tab_id {
            // A Red Team session also works in a tab of the user or one it opened.
            Some(tab) => self.has_tab(row.tab_id) || fence::is_scan_tab(tab),
            // A beacon names no tab.
            None => self.sent.went_out(row),
        };
        if of_scan && !held && !row.method.is_empty() {
            self.sent.note(row);
        }
    }

    /// The report's part about what this scan sent to the user's own site: its heading
    /// and its tables. `None` for a scan that had no yes to send anything.
    pub(crate) fn sent_part(&self, lang: Lang) -> Option<(String, Vec<Table>)> {
        let mark = self.own_mark.as_ref()?;
        let note = match self.purpose {
            ScanPurpose::ApiScan => lang.t("apiScan.sent.note").replace("{mark}", mark),
            // Its sessions write what each check needs, with no mark.
            ScanPurpose::RedTeam => lang.t("redteam.sent.note").to_owned(),
        };
        let heading = lang.t("apiScan.sent.heading").to_owned();
        Some((heading, self.sent.tables(note, lang)))
    }

    /// [`Self::sent_part`] for the Markdown report. Empty without one.
    pub(crate) fn sent_markdown(&self, lang: Lang) -> String {
        let Some((heading, tables)) = self.sent_part(lang) else {
            return String::new();
        };
        let mut out = format!("\n## {heading}\n");
        for table in &tables {
            crate::scan_params::md_table(&mut out, table, 1, lang);
        }
        out
    }
}

/// A request as the log names it: `POST /graphql PlaceOrder`.
fn call_name(request: &CapturedRequest) -> String {
    let body = request.body.as_deref();
    let body = body.and_then(|body| serde_json::from_str::<Value>(body).ok());
    let operation = url::Url::parse(&request.url)
        .map(|url| novelty::operation(&url, body.as_ref()))
        .unwrap_or_default();
    let name = format!("{} {} {operation}", request.method, path_of(&request.url));
    name.trim_end().to_owned()
}

/// [`level_line`] for a host the user proved: the retries of a disposable target, and
/// nothing that cannot be undone.
const OWN_LEVEL: &str = "강도: redteam. 사용자가 소유를 증명한 실제 사이트다. 각 체크에서 직전 응답(에러 메시지·반사 형태·상태코드 차이)을 근거로 인코딩/문맥/페이로드를 바꿔 최대 5회까지 적응 재시도할 수 있다. 삭제와 덮어쓰기와 결제와 메시지 발송은 하지 않는다. 워드리스트·대량 열거·레이트리밋 재시도는 여전히 금지.";

/// [`escalate_prompt`] for a real site: the impact is shown by reading only.
fn own_escalate_prompt(target: &str) -> String {
    format!(
        "에스컬레이션 단계: 확인된 취약점의 최종 임팩트를 읽기만으로 증명한다. 타겟 {target} 은 사용자가 소유를 증명한 실제 사이트이고 일회성이 아니다. 먼저 finding_list(category:\"vuln\") 로 이 호스트의 severity critical/high 인 항목을 최대 5개 고른다(임팩트 태그가 이미 붙은 것은 건너뛴다). SSTI 면 템플릿 산술과 설정 이름 읽기, SQLi 면 DB 버전 또는 데이터 한 행 읽기, BOLA 면 다른 테넌트 리소스 한 건 읽기, broken auth 면 인증 없이 보호 데이터 한 건 읽기까지만 한다. 파일 쓰기와 삭제와 덮어쓰기와 결제와 계정 변경과 메시지 발송은 하지 않는다. 다른 호스트로 요청하지 않는다. 읽은 개인정보와 비밀 값은 옮겨 적지 않고 필드 이름과 건수만 적는다. 임팩트가 증명되면 finding_add(category:\"vuln\", severity:\"critical\", tags:[\"impact\"]) 로 원본 finding id 를 evidenceIds 에 넣고 제목은 원본 finding 의 제목을 글자 그대로 쓰고 증명한 것은 본문에 써서 그 자리에서 바로 기록하고 그다음에 다음 항목으로 넘어간다. 이 세션은 시간 상한에서 강제로 끊기고 끊긴 뒤에는 기록할 수 없다. 증명에 실패하면 새로 기록하지 않는다. 끝나면 증명된 임팩트 개수만 한 줄로 답한다."
    )
}

/// [`SEND_RULE`] for a scan that may send forms.
const OWN_SEND_RULE: &str = "submit=true는 검색창과 옆에 단추가 없는 빈 한 줄 입력칸에서만 쓴다. 폼은 끝까지 채운 뒤 그 폼의 단추를 눌러 한 번씩 보낸다. 사용자가 이 사이트에 폼을 보내도 된다고 했다. 머리말과 꼬리말처럼 여러 페이지에 똑같이 나오는 폼의 단추에 (pressed on ...) 표시가 있으면 이미 보낸 폼이니 다시 보내지 않는다. 메시지와 메일과 문의와 초대처럼 사람에게 가는 것은 보내지 않는다. 결제와 주문과 구매와 삭제와 탈퇴와 로그아웃은 누르지 않는다.";

/// The part of [`OWN_SEND_RULE`] about a form that stands on several pages.
const SENT_BEFORE: &str = " 머리말과 꼬리말처럼 여러 페이지에 똑같이 나오는 폼의 단추에 (pressed on ...) 표시가 있으면 이미 보낸 폼이니 다시 보내지 않는다.";

/// [`FORM_RULE`] for a scan that may send forms: every new entry carries `mark`.
fn own_form_rule(mark: &str) -> String {
    let mail = mark.replace(' ', "-");
    format!(
        "- 폼의 빈 칸에는 나중에 찾아 지울 수 있는 값을 넣는다. 글자 칸은 \"{mark}\" 이고 이메일은 {mail}@example.com 이다. 숫자와 날짜와 선택 칸은 폼이 받는 평범한 값이다. 이미 값이 든 칸은 사용자의 것이니 바꾸지 않는다. 로그인 폼과 비밀번호를 바꾸는 폼은 채우지 않고 있다는 것만 본다."
    )
}

/// The requests of a scan that reached the user's own site and may have changed it.
#[derive(Default)]
pub(super) struct Sent {
    rows: Vec<SentRequest>,
    /// How many are over [`SENT_PER_ADDRESS`] and [`SENT_ROWS`].
    left_out: usize,
    /// What the request hook let go ([`ScanRun::take_own_writes`]).
    writes: Vec<OwnWrite>,
    /// Those the capture has a row for, listed or not, by the id of the row.
    seen: BTreeMap<String, OwnWrite>,
    /// What the tools of a Red Team scan sent past the hook and the capture.
    by_tools: Vec<ToolWrite>,
    /// How many more those sent than the fence keeps.
    by_tools_more: usize,
}

#[derive(Clone)]
struct SentRequest {
    id: String,
    /// Its method, address and operation, which [`SENT_PER_ADDRESS`] counts.
    kind: String,
    method: String,
    url: String,
    /// Epoch milliseconds.
    at: u64,
    status: Option<u16>,
    /// The id the answer names.
    created: Option<String>,
}

impl Sent {
    /// Take in `row`, or its answer when it is known already.
    fn note(&mut self, row: &StoredRequest) {
        if let Some(known) = self.rows.iter_mut().find(|sent| sent.id == row.request_id) {
            if known.status.is_none() && row.status.is_some() {
                known.status = row.status;
                known.created = created_id(row);
            }
            return;
        }
        let write = OwnWrite {
            method: row.method.clone(),
            url: row.url.clone(),
            ts: row.started_at,
        };
        let known = self.seen.insert(row.request_id.clone(), write).is_some();
        // What the user sent while they held the tab is not the scan's.
        let query = |body: Cow<'_, str>| own_send::is_graphql_query(&body);
        if known || row.user_held || row.request_text().is_some_and(query) {
            return;
        }
        self.list(SentRequest {
            id: row.request_id.clone(),
            kind: kind(&row.method, &row.url, &operation_of(row)),
            method: row.method.clone(),
            url: row.url.clone(),
            at: row.started_at,
            status: row.status,
            created: created_id(row),
        });
    }

    fn list(&mut self, sent: SentRequest) {
        let same = self.rows.iter().filter(|row| row.kind == sent.kind);
        if same.count() >= SENT_PER_ADDRESS || self.rows.len() >= SENT_ROWS {
            self.left_out += 1;
        } else {
            self.rows.push(sent);
        }
    }

    fn went_out(&self, row: &StoredRequest) -> bool {
        self.writes
            .iter()
            .any(|write| write.method == row.method && write.url == row.url)
    }

    /// The writes that went out and have no row: they timed out or wait for an answer.
    fn unanswered(&self) -> Vec<&OwnWrite> {
        let mut left: Vec<&OwnWrite> = self.writes.iter().collect();
        for seen in self.seen.values() {
            let nearest = (0..left.len())
                .filter(|&at| left[at].method == seen.method && left[at].url == seen.url)
                .min_by_key(|&at| left[at].ts.abs_diff(seen.ts));
            if let Some(at) = nearest {
                left.remove(at);
            }
        }
        left
    }

    /// The report's list with `note` above and a line below it: the rows, the writes without
    /// one and those of the tools.
    fn tables(&self, note: String, lang: Lang) -> Vec<Table> {
        let mut all = Self {
            rows: self.rows.clone(),
            left_out: self.left_out + self.by_tools_more,
            ..Self::default()
        };
        let unanswered = self.unanswered().into_iter().map(|write| (write, None));
        let by_tools = self.by_tools.iter().map(|sent| (&sent.write, sent.status));
        for (write, status) in unanswered.chain(by_tools) {
            all.list(SentRequest {
                id: String::new(),
                kind: kind(&write.method, &write.url, ""),
                method: write.method.clone(),
                url: write.url.clone(),
                at: write.ts,
                status,
                created: None,
            });
        }
        all.listed(note, lang)
    }

    fn listed(&self, note: String, lang: Lang) -> Vec<Table> {
        let line = |caption: String| Table {
            caption,
            ..Table::default()
        };
        if self.rows.is_empty() {
            return vec![line(lang.t("apiScan.sent.none").to_owned())];
        }
        let mut caption = note;
        if self.left_out > 0 {
            let more = lang.t("apiScan.sent.more");
            caption.push(' ');
            caption.push_str(&more.replace("{n}", &self.left_out.to_string()));
        }
        let mut rows: Vec<&SentRequest> = self.rows.iter().collect();
        rows.sort_by_key(|sent| sent.at);
        let list = Table {
            caption: String::new(),
            head: [
                "apiScan.sent.method",
                "apiScan.sent.address",
                "apiScan.sent.time",
                "apiScan.sent.status",
                "apiScan.sent.id",
            ]
            .map(|key| lang.t(key).to_owned())
            .to_vec(),
            rows: rows
                .into_iter()
                .map(|sent| {
                    vec![
                        sent.method.clone(),
                        crate::scan_report::scrub(&sent.url),
                        utc_seconds(sent.at),
                        sent.status.map_or_else(
                            || lang.t("apiScan.sent.noAnswer").to_owned(),
                            |status| status.to_string(),
                        ),
                        sent.created
                            .as_deref()
                            .map(crate::scan_report::scrub)
                            .unwrap_or_default(),
                    ]
                })
                .collect(),
        };
        let beacons = lang.t("apiScan.sent.beacons").to_owned();
        vec![line(caption), list, line(beacons)]
    }
}

fn kind(method: &str, url: &str, operation: &str) -> String {
    let address = url.split(['?', '#']).next().unwrap_or_default();
    format!("{method} {address} {operation}")
}

/// What `row` does when its address takes more than one thing: a GraphQL operation or a
/// Next.js Server Action.
fn operation_of(row: &StoredRequest) -> String {
    let action = row.request_headers.as_ref().and_then(|headers| {
        headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("next-action"))
            .map(|(_, id)| id.clone())
    });
    action.unwrap_or_else(|| {
        let body = row
            .request_text()
            .and_then(|body| serde_json::from_str::<Value>(&body).ok());
        url::Url::parse(&row.url)
            .map(|url| super::novelty::operation(&url, body.as_ref()))
            .unwrap_or_default()
    })
}

/// `2026-12-09T06:42:30.000Z` as `2026-12-09 06:42:30`.
fn utc_seconds(at: u64) -> String {
    rever_core::time::to_iso_string(at)
        .and_then(|iso| iso.get(..19).map(|seconds| seconds.replace('T', " ")))
        .unwrap_or_default()
}

/// The id the answer of `row` names: of its JSON object or of one directly in it, or the
/// last part of the address it leads to when that is an id.
fn created_id(row: &StoredRequest) -> Option<String> {
    row.response_body
        .as_deref()
        .filter(|_| row.response_body_base64 != Some(true))
        .and_then(|body| serde_json::from_str::<Value>(body).ok())
        .as_ref()
        .and_then(Value::as_object)
        .and_then(|fields| {
            id_of(fields).or_else(|| fields.values().filter_map(Value::as_object).find_map(id_of))
        })
        .or_else(|| row.response_headers.as_ref().and_then(led_to))
}

fn id_of(fields: &Map<String, Value>) -> Option<String> {
    ["id", "_id", "uuid"]
        .iter()
        .find_map(|name| match fields.get(*name)? {
            Value::String(id) if !id.is_empty() => Some(id.chars().take(ID_CHARS).collect()),
            Value::Number(id) => Some(id.to_string()),
            _ => None,
        })
}

/// The id at the end of the address in a redirect. A Next.js Server Action names it in a
/// header of its own (`/notes/7;push`).
fn led_to(headers: &Headers) -> Option<String> {
    let (_, address) = headers.iter().find(|(name, _)| {
        name.eq_ignore_ascii_case("location") || name.eq_ignore_ascii_case("x-action-redirect")
    })?;
    let path = address.split(['?', '#', ';']).next()?;
    let last = path.trim_end_matches('/').rsplit('/').next()?;
    rever_analysis::endpoint_template::is_id(last).then(|| last.to_owned())
}

#[cfg(test)]
mod tests {
    use super::super::prompts::explore_prompt;
    use super::super::{EXPLORE_TOOLS, LAB_OFF_LOOPBACK, holds_write_fence, may_explore};
    use super::super::{lab_hosts_for_test, own_hosts_for_test};
    use super::*;
    use serde_json::json;

    const OWN: &str = "https://notes.own-site.test/";
    /// Another host of the same domain, which the user did not prove.
    const SIBLING: &str = "https://api.own-site.test/";
    const FOREIGN: &str = "https://shop.example.com/";
    const PRIVATE: &str = "http://192.168.0.10/";
    const LOOPBACK: &str = "http://127.0.0.1:8099/";

    fn own() -> super::super::LabHostsForTest {
        own_hosts_for_test(&["notes.own-site.test", "127.0.0.1:8099"])
    }

    #[test]
    fn only_a_proven_host_off_loopback_is_an_own_site() {
        let _own = own();
        assert!(is_own_site(OWN) && is_own_site("notes.own-site.test"));
        for other in [SIBLING, FOREIGN, PRIVATE, LOOPBACK, ""] {
            assert!(!is_own_site(other), "{other}");
        }
    }

    #[test]
    fn a_red_team_scan_of_an_own_site_asks_at_its_full_level_only() {
        let _own = own();
        assert!(asks_for_checks("redteam", OWN));
        assert!(!asks_for_checks("probe", OWN) && !asks_for_checks("readonly", OWN));
        for other in [SIBLING, FOREIGN, PRIVATE, LOOPBACK] {
            assert!(!asks_for_checks("redteam", other), "{other}");
        }
    }

    #[test]
    fn a_yes_opens_the_active_checks_for_its_own_scan_only() {
        let _own = own();
        let mut scan = ScanRun::new(OWN, 4, "full");
        assert!(!scan.aggressive && scan.fenced());
        scan.allow_own_site();
        assert!(scan.aggressive && !scan.fenced());
        // A real site is never one where everything goes.
        assert!(!scan.disposable());
        assert!(!ScanRun::new(OWN, 4, "full").aggressive);
        let mut recon = ScanRun::new(OWN, 4, "readonly");
        recon.allow_own_site();
        assert!(!recon.aggressive);
    }

    #[test]
    fn the_checks_and_retries_reach_proven_hosts_only() {
        let _own = own();
        let mut scan = ScanRun::new(OWN, 4, "full");
        scan.allow_own_site();
        let (mine, sibling) = (format!("GET {OWN}api"), format!("GET {SIBLING}api"));
        assert!(scan.checks_at(&mine, &[]) && !scan.checks_at(&sibling, &[]));
        assert_eq!(scan.level_for(&mine, &[]), OWN_LEVEL);
        assert_eq!(scan.level_for(&sibling, &[]), level_line("full", false));
        assert!(scan.escalation().contains("읽기만으로 증명한다"));
    }

    // A finding about a missing limit or a cleartext password joins only one that says the
    // same, so an impact with a title of its own became a second finding.
    #[test]
    fn every_escalation_asks_for_the_title_of_the_original_finding() {
        for prompt in [
            escalate_prompt(),
            own_escalate_prompt(OWN),
            super::super::prompts::SAVE_PROMPT.to_owned(),
        ] {
            assert!(prompt.contains("제목은 원본 finding 의 제목을 글자 그대로 쓰고"));
            assert!(!prompt.contains("꼴로"));
        }
    }

    #[test]
    fn the_checks_repeat_no_order_and_nothing_the_user_sent() {
        let _own = own();
        let mut scan = ScanRun::new(OWN, 4, "full");
        scan.allow_own_site();
        scan.capture.lock().unwrap().tabs.insert(7);
        let sent = |tab: u64, path: &str| {
            CapturedRequest::from(&StoredRequest {
                tab_id: Some(tab),
                ..post("a1", path)
            })
        };
        let captured = [
            sent(7, "api/notes"),
            sent(8, "api/notes"),
            sent(8, "api/profile"),
            sent(7, "api/orders"),
            sent(7, "api/invites"),
            sent(7, "api/notes/remove"),
            CapturedRequest {
                body: Some("_method=DELETE".to_owned()),
                ..sent(7, "api/notes/7")
            },
        ];
        let checked = |endpoint: &str| {
            let (method, path) = endpoint.split_once(' ').unwrap();
            scan.checks_at(&format!("{method} {OWN}{path}"), &captured)
        };
        assert!(checked("POST api/notes") && checked("GET api/orders"));
        assert!(checked("GET api/bookings?id=7"));
        for left_out in [
            // Only the user sent this one.
            "POST api/profile",
            "POST api/orders",
            "POST api/invites",
            "POST api/notes/remove",
            // A form can ask for another method than its own.
            "POST api/notes/7",
            "DELETE api/notes",
            "GET logout",
            "GET users/sign_out",
        ] {
            assert!(!checked(left_out), "{left_out}");
        }
        // The checks start from the scan's own request.
        let replayable = scan.replayable(&captured);
        assert!(replayable.iter().all(|request| request.tab_id == Some(7)));
        assert_eq!(replayable.len(), 4);
    }

    #[test]
    fn a_yes_counts_for_no_other_host_the_user_proved() {
        let api = "https://api.own-site.test";
        let _own = own_hosts_for_test(&["notes.own-site.test", "api.own-site.test"]);
        let mut scan = ScanRun::new(OWN, 4, "full");
        scan.allow_own_site();
        scan.capture.lock().unwrap().tabs.insert(7);
        for other in [
            api,
            "https://notes.own-site.test:8443",
            "http://notes.own-site.test",
        ] {
            let endpoint = format!("GET {other}/notes");
            assert!(!scan.checks_at(&endpoint, &[]), "{other}");
            assert_eq!(scan.level_for(&endpoint, &[]), level_line("full", false));
        }
        let sending = sending();
        assert_eq!(sending.own_site_rule(), OwnSiteScan::Forms(OWN.to_owned()));
        assert_eq!(ScanRun::api_scan(OWN, 4).own_site_rule(), OwnSiteScan::Held);
        // The log names the other host once, for a page of the scan only.
        let said = |scan: &ScanRun| {
            let lines = scan
                .log
                .iter()
                .filter(|line| line.text.contains("api.own-site.test"));
            lines.count()
        };
        let url = format!("{api}/v1/users");
        scan.note_own_host(Some(8), &url);
        scan.note_own_host(None, &url);
        scan.note_own_host(Some(7), OWN);
        scan.note_own_host(Some(7), FOREIGN);
        assert_eq!((said(&scan), scan.own_notes.len()), (0, 0));
        scan.note_own_host(Some(7), &url);
        scan.note_own_host(Some(7), &url);
        assert_eq!((said(&scan), scan.own_notes.len()), (1, 1));
    }

    /// Whether the checks repeat a call to `path` with `body` that a page of a scan with a
    /// yes sent. With `action` it is a Server Action.
    fn repeated(path: &str, body: Option<&str>, action: bool) -> bool {
        let mut scan = ScanRun::new(OWN, 4, "full");
        scan.allow_own_site();
        scan.capture.lock().unwrap().tabs.insert(7);
        let header = ("Next-Action".to_owned(), "7f3a".to_owned());
        let captured = [CapturedRequest::from(&StoredRequest {
            request_post_data: body.map(str::to_owned),
            request_headers: action.then(|| [header].into_iter().collect()),
            ..post("a1", path)
        })];
        let checks = scan.checks_at(&format!("POST {OWN}{path}"), &captured);
        assert_eq!(checks, !scan.replayable(&captured).is_empty(), "{body:?}");
        checks
    }

    #[test]
    fn the_checks_repeat_no_operation_that_orders_or_that_nothing_names() {
        let _own = own();
        let graphql = |text: &str| json!({ "query": text }).to_string();
        for body in [
            graphql("mutation CreateNote { createNote(title: \"x\") { id } }"),
            // The usual answer of a mutation is no message to anybody.
            graphql("mutation { createNote(orderBy: ID) { userErrors { message } } }"),
            graphql("query Orders { orders { id } }"),
        ] {
            assert!(repeated("graphql", Some(&body), false), "{body}");
        }
        for body in [
            graphql("mutation DeleteNote { deleteNote(id: 1) }"),
            // The name says nothing about what it holds.
            graphql("mutation Save { sendInvite(to: \"x\") { id } }"),
            graphql("mutation { placeOrder { id } }"),
            r#"{"id":"3f9c"}"#.to_owned(),
            r#"[{"query":"{ notes { id } }"},{"query":"mutation { payNow }"}]"#.to_owned(),
        ] {
            assert!(!repeated("graphql", Some(&body), false), "{body}");
        }
        assert!(!repeated("graphql", None, false));
        let rpc = |method: &str| json!({ "jsonrpc": "2.0", "method": method }).to_string();
        assert!(repeated("api", Some(&rpc("notes.create")), false));
        assert!(!repeated("api", Some(&rpc("orders.place")), false));
        assert!(!repeated("api", Some(r#"{"jsonrpc":"2.0"}"#), false));
        // The id of a Server Action names nothing. A search is no GraphQL.
        assert!(!repeated("notes/new", Some("[\"x\"]"), true));
        assert!(repeated("api/search", Some(r#"{"query":"shoes"}"#), false));
    }

    #[test]
    fn the_checks_repeat_no_graphql_call_without_its_text() {
        let _own = own();
        let hash = r#""extensions":{"persistedQuery":{"version":1,"sha256Hash":"3f9c"}}"#;
        for body in [
            r#"{"operationName":"Save"}"#.to_owned(),
            r#"{"operationName":"GetNotes","query":""}"#.to_owned(),
            format!("{{{hash}}}"),
            format!(r#"{{"operationName":"Save",{hash}}}"#),
            r#"{"documentId":"3f9c","variables":{"id":7}}"#.to_owned(),
            r#"{"id":"3f9c","variables":{}}"#.to_owned(),
        ] {
            for path in ["graphql", "graphql/v1", "api"] {
                assert!(!repeated(path, Some(&body), false), "{path} {body}");
            }
        }
        assert!(repeated("api", Some(r#"{"id":"3f9c"}"#), false));
    }

    #[test]
    fn the_checks_repeat_no_call_whose_body_names_an_order() {
        let _own = own();
        for body in [
            // JSON-RPC 1.0 and a home-made RPC have no `jsonrpc`.
            r#"{"method":"orders.place","params":["x"],"id":1}"#,
            r#"{"action":"sendInvite"}"#,
            r#"[{"action":"create"},{"action":"deleteNote"}]"#,
            "action=send_newsletter&id=7",
            "_method=delete",
        ] {
            assert!(!repeated("api", Some(body), false), "{body}");
        }
        for body in [
            r#"{"action":"create","title":"order"}"#,
            "action=save&to=mail",
        ] {
            assert!(repeated("api", Some(body), false), "{body}");
        }
        // The same fields in a multipart form, with a file or without one.
        for (field, name, repeats) in [
            ("_method", "delete", false),
            ("action", "send_newsletter", false),
            ("action", "save", true),
            ("title", "order", true),
        ] {
            let part = "--b\r\nContent-Disposition: form-data; name=";
            let text = format!("{part}\"{field}\"\r\n\r\n{name}\r\n--b--\r\n");
            let file = format!("{part}\"photo\"; filename=\"a.png\"\r\n\r\nx\r\n");
            for body in [text.clone(), file + &text] {
                let checks = repeated("notes/7", Some(&body), false);
                assert_eq!(checks, repeats, "{body}");
            }
        }
    }

    #[test]
    fn a_scan_says_which_writes_its_checks_leave_out() {
        let _own = own();
        let mut scan = ScanRun::new(OWN, 4, "full");
        scan.allow_own_site();
        scan.capture.lock().unwrap().tabs.insert(7);
        let sent = |tab: u64, path: &str, body: &str| {
            CapturedRequest::from(&StoredRequest {
                tab_id: Some(tab),
                request_post_data: Some(body.to_owned()),
                ..post("a1", path)
            })
        };
        let order = r#"{"operationName":"PlaceOrder"}"#;
        let captured = [
            sent(7, "api/notes", "{}"),
            sent(7, "graphql", order),
            sent(7, "graphql", order),
            sent(7, "api/orders?id=1", "{}"),
            // The user sent this one, so no check was ever about it.
            sent(8, "api/invites", "{}"),
        ];
        let mut actions = Vec::new();
        scan.enter_probes(&mut |_| Err("no model".to_owned()), &captured, &mut actions);
        let lines = scan.log.iter().map(|line| line.text.as_str());
        let named: Vec<&str> = lines.filter(|line| line.contains("Not checked")).collect();
        assert_eq!(
            named,
            [
                "Not checked: POST /api/orders. It could delete or order or reach people.",
                "Not checked: POST /graphql PlaceOrder. It could delete or order or reach people.",
            ]
        );
        assert_eq!(
            scan.notes(Lang::En).last().map(String::as_str),
            Some("Writes not checked: 2. They could delete or order or reach people.")
        );
    }

    #[test]
    fn a_yes_to_a_scan_that_does_not_explore_opens_nothing() {
        let _own = own();
        let mut scan = ScanRun::api_scan(OWN, 4);
        scan.set_explore(false, true);
        scan.allow_own_site();
        assert!(scan.holds_fence() && scan.sent_part(Lang::En).is_none());
        // Neither does one the scan had before it stopped to explore.
        let mut scan = sending();
        assert!(!scan.holds_fence());
        scan.set_explore(false, false);
        assert!(scan.holds_fence() && scan.sent_part(Lang::En).is_none());
        assert_eq!(scan.own_site_rule(), OwnSiteScan::Held);
    }

    #[test]
    fn a_worker_on_a_real_site_never_lists_the_users_requests() {
        let _own = own();
        for target in [OWN, SIBLING, FOREIGN] {
            assert!(is_real_site(target), "{target}");
        }
        assert!(!is_real_site(LOOPBACK) && !is_real_site(PRIVATE));
        for scan in [sending(), ScanRun::api_scan(OWN, 4)] {
            assert!(!scan.explore_tools().contains(&"list_requests"));
        }
    }

    #[test]
    fn a_yes_changes_nothing_on_any_other_target() {
        let _lab = lab_hosts_for_test(&[LAB_OFF_LOOPBACK]);
        rever_scope::fence::set_owned_hosts(&["notes.own-site.test"]);
        let state = |scan: &ScanRun| {
            let endpoint = format!("GET {}api", scan.target);
            (
                (scan.aggressive, scan.fenced(), scan.holds_fence()),
                (scan.disposable(), scan.level_for(&endpoint, &[])),
                (scan.escalation(), scan.forms_line()),
                scan.sent_part(Lang::En),
            )
        };
        for target in [SIBLING, FOREIGN, PRIVATE, LOOPBACK, LAB_OFF_LOOPBACK] {
            let mut red_team = ScanRun::new(target, 4, "full");
            let mut api = ScanRun::api_scan(target, 4);
            let before = (state(&red_team), state(&api));
            red_team.allow_own_site();
            api.allow_own_site();
            assert_eq!((state(&red_team), state(&api)), before, "{target}");
            // As on main: only loopback runs the active checks, and only a public host
            // has its writes held.
            assert_eq!(red_team.aggressive, target == LOOPBACK, "{target}");
            assert_eq!(api.holds_fence(), holds_write_fence(target), "{target}");
            assert_eq!(
                holds_write_fence(target),
                [SIBLING, FOREIGN].contains(&target),
                "{target}"
            );
            // A no explores none of them.
            assert!(!explore_confirmed(target, Some(false)), "{target}");
            assert!(explore_confirmed(target, Some(true)), "{target}");
        }
    }

    #[test]
    fn a_lab_mark_gives_an_own_site_no_yes() {
        let _lab = lab_hosts_for_test(&[OWN]);
        rever_scope::fence::set_owned_hosts(&["notes.own-site.test"]);
        assert!(!ScanRun::new(OWN, 4, "full").aggressive);
        assert!(ScanRun::api_scan(OWN, 4).holds_fence());
        assert!(asks_for_checks("full", OWN));
    }

    #[test]
    fn an_api_scan_of_an_own_site_holds_writes_until_a_yes() {
        let _own = own();
        let mut scan = ScanRun::api_scan(OWN, 4);
        scan.set_explore(true, true);
        assert!(scan.holds_fence() && scan.forms_line().is_none());
        scan.allow_own_site();
        assert!(!scan.holds_fence() && scan.forms_line().is_some());
        // Both answers explore. A start nobody was asked about only watches.
        let explores = |answer| may_explore(OWN, explore_confirmed(OWN, answer));
        assert_eq!(
            [Some(true), Some(false), None].map(explores),
            [true, true, false]
        );
    }

    #[test]
    fn a_worker_sends_forms_with_the_mark_only_after_a_yes() {
        let _own = own();
        let prompt = || explore_prompt(1, OWN, "own-site.test", EXPLORE_TOOLS, true);
        let mut scan = ScanRun::api_scan(OWN, 4);
        assert_eq!(scan.with_forms(prompt()), prompt());
        assert!(prompt().contains(SEND_RULE) && prompt().contains(FORM_RULE));
        scan.own_mark = Some("rever test 7f3a".to_owned());
        let sends = scan.with_forms(prompt());
        assert!(!sends.contains(SEND_RULE) && !sends.contains(FORM_RULE));
        for rule in [
            "\"rever test 7f3a\"",
            "rever-test-7f3a@example.com",
            "한 번씩 보낸다",
            "결제와 주문과 구매와 삭제와 탈퇴와 로그아웃은 누르지 않는다",
            "초대처럼 사람에게 가는 것은 보내지 않는다",
        ] {
            assert!(sends.contains(rule), "{rule}");
        }
    }

    #[test]
    fn a_mark_can_be_told_from_other_text() {
        let mark = new_mark();
        let digits = mark.strip_prefix("rever test ").unwrap();
        assert!(digits.len() == 4 && digits.chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// The scan of [`OWN`] with a yes, whose tab is 7.
    fn sending() -> ScanRun {
        let mut scan = ScanRun::api_scan(OWN, 4);
        scan.set_explore(true, true);
        scan.allow_own_site();
        scan.own_mark = Some("rever test 7f3a".to_owned());
        scan.started_ms = 1_000;
        scan.capture.lock().unwrap().tabs.insert(7);
        scan
    }

    /// The rows of the report's list.
    fn listed(scan: &ScanRun) -> Vec<Vec<String>> {
        let (_, tables) = scan.sent_part(Lang::En).unwrap();
        tables.into_iter().flat_map(|table| table.rows).collect()
    }

    fn post(id: &str, path: &str) -> StoredRequest {
        StoredRequest {
            request_id: id.to_owned(),
            method: "POST".to_owned(),
            url: format!("{OWN}{path}"),
            started_at: 1_798_094_550_000,
            tab_id: Some(7),
            ..StoredRequest::default()
        }
    }

    #[test]
    fn the_report_lists_what_reached_the_own_site() {
        let _own = own();
        let mut scan = sending();
        let mut row = post("a1", "api/notes");
        scan.note_sent(&row);
        row.status = Some(201);
        row.response_body = Some(r#"{"note":{"id":42,"title":"rever test 7f3a"}}"#.to_owned());
        scan.note_sent(&row);
        scan.note_sent(&row);
        scan.note_sent(&post("a2", "notes/new"));
        // The hook saw the first one too, and one that never got an answer.
        for (path, ts) in [("api/notes", 0), ("api/slow", 1_000)] {
            scan.sent.writes.push(OwnWrite {
                method: "POST".to_owned(),
                url: format!("{OWN}{path}"),
                ts: 1_798_094_550_000 + ts,
            });
        }
        let (heading, tables) = scan.sent_part(Lang::En).unwrap();
        assert_eq!(heading, "Sent to your site");
        let [above, _, below] = &tables[..] else {
            panic!("{tables:?}");
        };
        assert!(above.caption.contains("\"rever test 7f3a\""));
        // A beacon names no tab, so the list may hold one of the user's own.
        assert!(
            below
                .caption
                .ends_with("can also come from a tab of yours.")
        );
        let at = "2026-12-24 06:42:30";
        assert_eq!(
            listed(&scan),
            [
                [
                    "POST",
                    "https://notes.own-site.test/api/notes",
                    at,
                    "201",
                    "42"
                ],
                [
                    "POST",
                    "https://notes.own-site.test/notes/new",
                    at,
                    "no answer",
                    ""
                ],
                [
                    "POST",
                    "https://notes.own-site.test/api/slow",
                    "2026-12-24 06:42:31",
                    "no answer",
                    ""
                ],
            ]
        );
        let markdown = scan.sent_markdown(Lang::En);
        assert!(
            markdown.starts_with("\n## Sent to your site\n"),
            "{markdown}"
        );
        assert!(markdown.contains("| 201 | 42 |"), "{markdown}");
    }

    #[test]
    fn the_report_leaves_out_what_the_scan_did_not_send_there() {
        let _own = own();
        let mut scan = sending();
        let base = || post("a1", "api/notes");
        let query = r#"{"query":"query Notes { notes { id } }"}"#;
        for row in [
            StoredRequest {
                method: "GET".to_owned(),
                ..base()
            },
            // Held or answered by the app.
            StoredRequest {
                request_id: "servo-4".to_owned(),
                status: Some(204),
                ..base()
            },
            StoredRequest {
                url: format!("{SIBLING}api/notes"),
                ..base()
            },
            StoredRequest {
                url: format!("{FOREIGN}api/notes"),
                ..base()
            },
            // The user's own tab, a call from before the scan and one of the user's in
            // a tab they took over.
            StoredRequest {
                tab_id: Some(8),
                ..base()
            },
            StoredRequest {
                started_at: 999,
                ..base()
            },
            StoredRequest {
                user_held: true,
                ..base()
            },
            StoredRequest {
                request_post_data: Some(query.to_owned()),
                ..base()
            },
        ] {
            scan.note_sent(&row);
        }
        let (_, tables) = scan.sent_part(Lang::En).unwrap();
        assert_eq!(listed(&scan), Vec::<Vec<String>>::new());
        assert_eq!(tables.len(), 1);
        assert_eq!(
            tables[0].caption,
            "This scan saw no request that changes data."
        );
        // A beacon names no tab: the hook knows that a page of the scan sent it.
        let beacon = StoredRequest {
            tab_id: None,
            ..post("a9", "beat")
        };
        scan.note_sent(&beacon);
        assert!(listed(&scan).is_empty());
        scan.sent.writes.push(OwnWrite {
            method: "POST".to_owned(),
            url: beacon.url.clone(),
            ts: beacon.started_at,
        });
        scan.note_sent(&beacon);
        assert_eq!(listed(&scan).len(), 1);
        // A GraphQL mutation is a write.
        scan.note_sent(&StoredRequest {
            request_id: "a3".to_owned(),
            request_post_data: Some(query.replace("query Notes", "mutation Add")),
            ..base()
        });
        assert_eq!(listed(&scan).len(), 2);
    }

    #[test]
    fn a_held_call_that_hides_its_operation_is_said_once() {
        let _own = own();
        let mut scan = sending();
        for (id, path) in [
            ("servo-1", "api/orders"),
            ("servo-2", "graphql"),
            ("servo-3", "graphql"),
        ] {
            scan.note_sent(&post(id, path));
        }
        assert!(listed(&scan).is_empty());
        let said = scan.log.iter().filter(|line| line.text.contains("GraphQL"));
        assert_eq!(said.count(), 1);
    }

    #[test]
    fn a_page_that_reports_all_the_time_does_not_fill_the_list() {
        let _own = own();
        let mut scan = sending();
        for n in 0..SENT_PER_ADDRESS + 3 {
            let row = post(&format!("beat{n}"), &format!("beat?n={n}"));
            scan.note_sent(&row);
            scan.note_sent(&row);
        }
        scan.note_sent(&post("a1", "api/notes"));
        assert_eq!(listed(&scan).len(), SENT_PER_ADDRESS + 1);
        let (_, tables) = scan.sent_part(Lang::En).unwrap();
        assert!(
            tables[0]
                .caption
                .ends_with("3 more requests are not in this list.")
        );
        // Another action of the same address is not one of those.
        let action = |name: &str| (name.to_owned(), "40af".to_owned());
        scan.note_sent(&StoredRequest {
            request_headers: Some([action("Next-Action")].into_iter().collect()),
            ..post("a2", "beat")
        });
        assert_eq!(listed(&scan).len(), SENT_PER_ADDRESS + 2);
    }

    #[test]
    fn only_a_scan_with_a_yes_has_the_part() {
        let _own = own();
        for scan in [ScanRun::api_scan(OWN, 4), ScanRun::new(OWN, 4, "full")] {
            assert_eq!(scan.sent_part(Lang::En), None);
            assert_eq!(scan.sent_markdown(Lang::En), "");
        }
        // Below its full level a Red Team scan asks nothing, so it has no yes.
        let mut recon = ScanRun::new(OWN, 4, "readonly");
        recon.allow_own_site();
        assert!(!recon.has_own_yes() && recon.sent_part(Lang::En).is_none());
        assert_eq!(recon.own_site_rule(), OwnSiteScan::Held);
    }

    #[test]
    fn a_red_team_report_counts_what_its_pages_and_its_tools_sent() {
        let _serial = crate::intercept::fence_serial();
        let _own = own();
        let mut scan = ScanRun::new(OWN, 4, "full");
        scan.allow_own_site();
        scan.started_ms = 1_000;
        scan.capture.lock().unwrap().tabs.insert(7);
        fence::set_own_site_scan(Some(scan.own_site_rule()));
        fence::judge_tools();
        // A tab of the user the scan works in, and one it left alone.
        fence::add_scan_tab(8);
        scan.note_sent(&post("a1", "api/notes"));
        for (tab, path) in [(8, "signup"), (9, "private")] {
            scan.note_sent(&StoredRequest {
                tab_id: Some(tab),
                ..post(path, path)
            });
        }
        let send = |method: &str, path: &str| {
            let url = format!("{OWN}{path}");
            own_send::admit(own_send::Outgoing::new::<str>(method, url, [], None))
        };
        send("POST", "api/search").unwrap().answered(500);
        send("PUT", "api/notes/7").unwrap();
        send("GET", "api/notes").unwrap().answered(200);
        assert!(send("POST", "api/orders").is_err());
        scan.take_own_writes();
        scan.take_own_writes();
        fence::set_own_site_scan(None);
        let mut sent: Vec<[String; 3]> = listed(&scan)
            .into_iter()
            .map(|row| [row[0].clone(), row[1].replace(OWN, ""), row[3].clone()])
            .collect();
        sent.sort();
        assert_eq!(
            sent,
            [
                ["POST", "api/notes", "no answer"],
                ["POST", "api/search", "500"],
                ["POST", "signup", "no answer"],
                ["PUT", "api/notes/7", "no answer"],
            ]
        );
        // Its sessions write no mark, so the report promises none.
        let markdown = scan.sent_markdown(Lang::En);
        assert!(markdown.starts_with("\n## Sent to your site\n"));
        assert!(markdown.contains("This scan and its checks sent these requests."));
        assert!(!markdown.contains("rever test"), "{markdown}");
    }

    #[test]
    fn what_the_user_sent_before_a_red_team_scan_is_not_in_its_report() {
        let _serial = crate::intercept::fence_serial();
        let _own = own();
        let mut scan = ScanRun::new(OWN, 4, "full");
        scan.allow_own_site();
        fence::set_own_site_scan(Some(scan.own_site_rule()));
        // The user ordered something in this tab, then a session of the scan works in it.
        fence::add_scan_tab(8);
        for (path, started_at) in [
            ("api/orders", scan.started_ms - 1),
            ("api/notes", scan.started_ms),
        ] {
            scan.note_sent(&StoredRequest {
                tab_id: Some(8),
                started_at,
                ..post(path, path)
            });
        }
        fence::set_own_site_scan(None);
        let sent = listed(&scan);
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0][1], format!("{OWN}api/notes"));
    }

    #[test]
    fn a_red_team_scan_without_a_yes_says_that_writes_are_held() {
        let _own = own();
        let said = |target: &str, yes: bool| {
            let mut scan = ScanRun::new(target, 4, "full");
            if yes {
                scan.allow_own_site();
            }
            let mut spawn = |_: &str| Err("no session in a test".to_owned());
            scan.pump(&mut spawn, &[]);
            let held = Lang::En.t("scan.log.writesHeld");
            scan.log.iter().any(|line| line.text == held)
        };
        assert!(said(OWN, false));
        assert!(!said(OWN, true) && !said(FOREIGN, false) && !said(LOOPBACK, false));
    }

    #[test]
    fn the_id_is_read_from_the_body_or_the_redirect() {
        let body = |body: &str| {
            created_id(&StoredRequest {
                response_body: Some(body.to_owned()),
                ..StoredRequest::default()
            })
        };
        assert_eq!(body(r#"{"id":"n-1"}"#).as_deref(), Some("n-1"));
        assert_eq!(body(r#"{"data":{"_id":7}}"#).as_deref(), Some("7"));
        assert_eq!(body(r#"{"ok":true}"#), None);
        assert_eq!(body(r#"0:{"a":"$@1"}"#), None);
        let redirect = |name: &str, value: &str| {
            let header = (name.to_owned(), value.to_owned());
            created_id(&StoredRequest {
                response_headers: Some([header].into_iter().collect()),
                ..StoredRequest::default()
            })
        };
        assert_eq!(
            redirect("Location", "/notes/42?new=1").as_deref(),
            Some("42")
        );
        assert_eq!(
            redirect("x-action-redirect", "/notes/42;push").as_deref(),
            Some("42")
        );
        assert_eq!(redirect("location", "/notes"), None);
    }
}
