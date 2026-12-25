//! Interface strings in English and Korean.
//!
//! Port of `src/renderer/src/stores/i18n.ts`: the dictionaries are the Electron app's
//! own (generated into locales.rs); a missing Korean entry falls back to English.

use crate::locales::STRINGS;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    En,
    Ko,
}

// Kept in key order: `Lang::t` finds a key by binary search.
/// Strings the Rust app added: the Electron dictionaries (`locales.rs`) never had them.
const PORT_STRINGS: &[(&str, &str, &str)] = &[
    (
        "apiScan.creds.caption",
        "The calls of this host sent {n} credential(s). The source is where this scan saw the value first.",
        "이 호스트의 호출이 자격 증명 {n}개를 보냈습니다. 출처는 이 스캔이 값을 처음 본 곳입니다.",
    ),
    ("apiScan.creds.chars", "{n} chars", "{n}자"),
    ("apiScan.creds.claims", "claims {names}", "클레임 {names}"),
    ("apiScan.creds.cookie", "cookie", "쿠키"),
    (
        "apiScan.creds.customHeader",
        "custom header",
        "사용자 정의 헤더",
    ),
    (
        "apiScan.creds.cut",
        "Only its first 8 KiB is shown",
        "앞의 8 KiB만 보여 줍니다",
    ),
    ("apiScan.creds.field", "field", "필드"),
    ("apiScan.creds.heading", "Credentials", "자격 증명"),
    (
        "apiScan.creds.host",
        "issued by a call of {host} that is not a listed endpoint",
        "{host}의 목록에 없는 호출에서 발급",
    ),
    (
        "apiScan.creds.issued",
        "issued by {endpoint} ({field})",
        "{endpoint} 응답에서 발급 ({field})",
    ),
    (
        "apiScan.creds.more",
        "{first} and {n} more",
        "{first} 외 {n}개",
    ),
    (
        "apiScan.creds.notCaptured",
        "set by this response. Sending was not captured",
        "이 응답이 설정함. 보낸 기록은 캡처에 없음",
    ),
    ("apiScan.creds.notSearched", "not searched", "찾지 않음"),
    (
        "apiScan.creds.notice",
        "This report contains live credentials. Do not share it.",
        "이 리포트에는 실제 자격 증명이 들어 있습니다. 다른 사람과 공유하지 마세요.",
    ),
    ("apiScan.creds.opaque", "opaque value", "불투명 값"),
    (
        "apiScan.creds.outside",
        "issued by a host outside this report",
        "이 리포트 밖의 호스트에서 발급",
    ),
    (
        "apiScan.creds.page",
        "in the page file {file}",
        "페이지 파일 {file}에 들어 있음",
    ),
    ("apiScan.creds.responseBody", "response body", "응답 본문"),
    (
        "apiScan.creds.responseField",
        "response field {name}",
        "응답 필드 {name}",
    ),
    (
        "apiScan.creds.responseHeader",
        "response header {name}",
        "응답 헤더 {name}",
    ),
    ("apiScan.creds.sentBy", "Sent by", "보낸 곳"),
    ("apiScan.creds.source", "Source", "출처"),
    ("apiScan.creds.unknown", "unknown", "알 수 없음"),
    (
        "apiScan.creds.unknownNote",
        "Unknown means no response or page file this scan captured held the value. It may be derived or signed. It may also have been issued or stored before the scan: the report does not tell that apart.",
        "알 수 없음은 이 스캔이 캡처한 응답과 페이지 파일 어디에도 값이 없었다는 뜻입니다. 계산하거나 서명한 값일 수 있습니다. 스캔 전에 발급되거나 저장된 값일 수도 있으며 리포트는 이를 구분하지 않습니다.",
    ),
    ("apiScan.creds.value", "Value", "값"),
    (
        "apiScan.creds.values",
        "{n} values were seen and the newest is shown",
        "값 {n}개를 봤고 가장 새 값을 보여 줍니다",
    ),
    ("apiScan.creds.what", "What", "종류"),
    (
        "apiScan.export.unsignedMany",
        "Your sign-in was left out for {n} hosts that are not the scan target's site.",
        "스캔 대상과 다른 사이트인 호스트 {n}곳에는 로그인 정보를 넣지 않았습니다.",
    ),
    (
        "apiScan.export.unsignedOne",
        "Your sign-in was left out for {host}: it is not the scan target's site.",
        "{host}에는 로그인 정보를 넣지 않았습니다. 스캔 대상과 다른 사이트입니다.",
    ),
    (
        "apiScan.map.called",
        "{n} endpoint(s) called during the scan.",
        "스캔 중에 엔드포인트 {n}개를 호출했습니다.",
    ),
    (
        "apiScan.map.calledAsApi",
        "Another site. The scanned pages called it as an API.",
        "다른 사이트입니다. 스캔한 페이지가 이 호스트를 API로 호출했습니다.",
    ),
    (
        "apiScan.map.count",
        "{n} endpoint(s) on {hosts} host(s).",
        "호스트 {hosts}곳에서 엔드포인트 {n}개를 찾았습니다.",
    ),
    (
        "apiScan.map.earlier",
        "### Seen in an earlier session",
        "### 이전 세션에서 본 엔드포인트",
    ),
    (
        "apiScan.map.hidden",
        "{n} static file(s) and preflight (OPTIONS) call(s) are left out of this map.",
        "정적 파일과 사전 요청(OPTIONS) {n}개는 이 지도에서 뺐습니다.",
    ),
    (
        "apiScan.map.hostCount",
        "{n} endpoint(s)",
        "엔드포인트 {n}개",
    ),
    (
        "apiScan.map.lastStatus",
        "last status {n}",
        "마지막 상태 {n}",
    ),
    (
        "apiScan.map.leftOutHost",
        "{n} page(s) on {host} were left out: its pages found no new endpoint.",
        "{host} 페이지에서 새 엔드포인트가 나오지 않아 페이지 {n}개를 넣지 않았습니다.",
    ),
    (
        "apiScan.map.leftOutLedger",
        "{n} page(s) were left out: the page ledger was full.",
        "페이지 장부가 가득 차서 페이지 {n}개를 넣지 않았습니다.",
    ),
    (
        "apiScan.map.leftOutParent",
        "{n} page(s) under {parent} were left out.",
        "{parent} 아래 페이지 {n}개를 넣지 않았습니다.",
    ),
    (
        "apiScan.map.leftOutShape",
        "{n} page(s) of {shape} were left out: its pages found no new endpoint.",
        "{shape} 페이지에서 새 엔드포인트가 나오지 않아 페이지 {n}개를 넣지 않았습니다.",
    ),
    (
        "apiScan.map.leftUnfinished",
        "{n} page(s) were left unfinished: new endpoints still came after {max} actions.",
        "동작 {max}번 뒤에도 새 엔드포인트가 나와서 페이지 {n}개를 끝내지 못했습니다.",
    ),
    (
        "apiScan.map.noCommand",
        "{n} endpoint(s) the scan saw on {host} have no command in this map or the export. The Client shelf keeps the newest {max} of a host.",
        "스캔이 {host}에서 본 엔드포인트 {n}개는 이 지도와 export에 명령이 없습니다. Client 보관함은 호스트마다 최근 {max}개만 둡니다.",
    ),
    ("apiScan.map.noStatus", "no status", "상태 없음"),
    (
        "apiScan.map.none",
        "# API map\n\nNo API endpoint was seen during the scan.\n",
        "# API 지도\n\n스캔 중에 본 API 엔드포인트가 없습니다.\n",
    ),
    (
        "apiScan.map.noneCalled",
        "No API endpoint was called during the scan.",
        "스캔 중에 호출한 API 엔드포인트가 없습니다.",
    ),
    (
        "apiScan.map.notCalled",
        "{n} endpoint(s). The scan did not call these.",
        "엔드포인트 {n}개입니다. 이번 스캔은 이 엔드포인트를 호출하지 않았습니다.",
    ),
    (
        "apiScan.map.onlyHidden",
        "# API map\n\nThe scan saw only static files and preflights. They are hidden.\n",
        "# API 지도\n\n스캔이 본 것은 정적 파일과 사전 요청뿐이며 숨겼습니다.\n",
    ),
    (
        "apiScan.map.others",
        "## Other hosts\n\nThe pages also called these hosts. They are not mapped:",
        "## 다른 호스트\n\n페이지가 이 호스트도 호출했습니다. 지도에는 넣지 않았습니다:",
    ),
    (
        "apiScan.map.sameSite",
        "Same site as the scan target.",
        "스캔 대상과 같은 사이트입니다.",
    ),
    (
        "apiScan.map.summarized",
        "{n} of the {total} endpoint(s) of {host} summarized. A summary is what the model read from the path and the field names: an inference, not a fact read from the site.",
        "{host}의 엔드포인트 {total}개 중 {n}개를 요약했습니다. 요약은 모델이 경로와 필드 이름을 읽고 추론한 것이며 사이트에서 읽은 사실이 아닙니다.",
    ),
    (
        "apiScan.map.title",
        "# API map of {host}",
        "# {host} API 지도",
    ),
    (
        "apiScan.messages.count",
        "Messages sent: {s}. Messages received: {r}.",
        "메시지를 {s}개 보내고 {r}개 받았습니다.",
    ),
    ("apiScan.messages.direction", "Direction", "방향"),
    (
        "apiScan.messages.none",
        "No messages were seen.",
        "본 메시지가 없습니다.",
    ),
    (
        "apiScan.messages.open",
        "This stream was still open. Its messages can be read only after it ends.",
        "스트림이 아직 열려 있었습니다. 메시지는 스트림이 끝난 뒤에만 읽을 수 있습니다.",
    ),
    ("apiScan.messages.received", "received", "받음"),
    ("apiScan.messages.sent", "sent", "보냄"),
    ("apiScan.params.body", "body", "본문"),
    (
        "apiScan.params.cut",
        "{n} calls sent a body that was cut or is over 1 MiB. It was not read.",
        "본문이 잘렸거나 1 MiB를 넘는 호출 {n}건은 읽지 않았습니다.",
    ),
    ("apiScan.params.example", "Example", "예시"),
    ("apiScan.params.field", "Field", "필드"),
    ("apiScan.params.header", "header", "헤더"),
    ("apiScan.params.heading", "Parameters", "파라미터"),
    ("apiScan.params.masked", "masked", "가림"),
    ("apiScan.params.more", "{n} more not shown", "{n}개 생략"),
    ("apiScan.params.name", "Name", "이름"),
    (
        "apiScan.params.no",
        "no ({k} of {n})",
        "아니오 ({n}건 중 {k}건)",
    ),
    (
        "apiScan.params.noAnswer",
        "No JSON answer",
        "JSON 응답 없음",
    ),
    (
        "apiScan.params.noInput",
        "The captured calls sent no input.",
        "캡처한 호출에 보낸 입력이 없습니다.",
    ),
    (
        "apiScan.params.notCalled",
        "This scan did not call this endpoint. It is listed from an earlier session.",
        "이번 스캔에서는 호출되지 않았습니다. 이전 세션에서 본 엔드포인트입니다.",
    ),
    (
        "apiScan.params.notKept",
        "This scan called this endpoint. No calls were retained.",
        "이번 스캔에서 호출됐지만 호출 내용을 보관하지 못했습니다.",
    ),
    (
        "apiScan.params.notRead",
        "{n} calls sent a body that is not JSON or a form. It was not read.",
        "본문이 JSON이나 폼이 아닌 호출 {n}건은 읽지 않았습니다.",
    ),
    ("apiScan.params.oneCall", "one call only", "호출 1건뿐"),
    ("apiScan.params.or", " or ", " 또는 "),
    ("apiScan.params.path", "path", "경로"),
    (
        "apiScan.params.preflight",
        "Preflight seen (OPTIONS)",
        "사전 요청(OPTIONS)을 봤습니다",
    ),
    ("apiScan.params.query", "query", "쿼리"),
    (
        "apiScan.params.request",
        "Request (captured calls: {n})",
        "요청 (캡처 호출 {n}건)",
    ),
    ("apiScan.params.required", "Required", "필수"),
    ("apiScan.params.response", "Response fields", "응답 필드"),
    ("apiScan.params.status", "status {codes}", "상태 {codes}"),
    ("apiScan.params.type", "Type", "타입"),
    ("apiScan.params.where", "Where", "위치"),
    ("apiScan.params.yes", "yes", "예"),
    (
        "apiScan.params.yesOf",
        "yes ({n} of {n})",
        "예 ({n}건 중 {n}건)",
    ),
    (
        "apiScan.report.frameworkFiles",
        "Static files and preflights ({n})",
        "정적 파일과 사전 요청 ({n}개)",
    ),
    ("apimap.hiddenStatic", "{n} hidden", "{n}개 숨김"),
    ("apimap.hideStatic", "Hide static", "정적 숨기기"),
    ("chat.tools.ran", "Ran {n} tools", "도구 {n}개 실행함"),
    (
        "chat.tools.running",
        "Running {n} tools",
        "도구 {n}개 실행 중",
    ),
    ("chat.working", "Working…", "작업 중…"),
    (
        "client.empty",
        "No API calls yet. Browse a site and its API is collected here.",
        "No API calls yet. Browse a site and its API is collected here.",
    ),
    ("client.export", "Export CLI", "Export CLI"),
    (
        "client.exported",
        "Exported {n} endpoint(s). Copied the API list command to the clipboard.",
        "Exported {n} endpoint(s). Copied the API list command to the clipboard.",
    ),
    ("client.in.body", "body", "body"),
    ("client.in.path", "path", "path"),
    ("client.in.query", "query", "query"),
    ("client.in.received", "received", "received"),
    ("client.in.sent", "sent", "sent"),
    (
        "client.noMatch",
        "No endpoint matches.",
        "No endpoint matches.",
    ),
    (
        "client.notExported",
        "Not exported: {error}",
        "Not exported: {error}",
    ),
    (
        "client.notSaved",
        "Not saved: {error}",
        "Not saved: {error}",
    ),
    ("client.out", "response", "response"),
    ("client.required", "required", "required"),
    ("client.save", "Save request", "Save request"),
    ("client.saved", "Saved", "Saved"),
    ("client.search", "Filter endpoints", "Filter endpoints"),
    (
        "client.skeleton",
        "No captured call is left. This request is built from the saved structure.",
        "No captured call is left. This request is built from the saved structure.",
    ),
    (
        "cmd.collaborator",
        "Collaborator (local)",
        "Collaborator (local)",
    ),
    ("cmd.comparer", "Comparer", "Comparer"),
    ("cmd.decoder", "Decoder", "Decoder"),
    ("cmd.intruder", "Intruder", "Intruder"),
    ("cmd.matchReplace", "Match & Replace", "Match & Replace"),
    ("cmd.more", "More", "더보기"),
    ("cmd.scope", "Scope", "Scope"),
    (
        "cmd.scopeFilter",
        "Toggle in-scope-only traffic",
        "스코프 내 트래픽만 보기",
    ),
    ("cmd.sequencer", "Sequencer", "Sequencer"),
    ("cmp.diff", "Diff", "차이"),
    (
        "cmp.identical",
        "The two requests are identical.",
        "두 요청이 동일합니다.",
    ),
    (
        "cmp.pickTwo",
        "Pick two captured requests to compare.",
        "비교할 요청 두 개를 고르세요.",
    ),
    ("cmp.title", "Comparer", "Comparer"),
    ("cmp.traffic", "Traffic", "트래픽"),
    ("collab.colMethod", "Method", "메서드"),
    ("collab.colPath", "Path", "경로"),
    ("collab.colSource", "Source", "출처"),
    ("collab.colTime", "Time", "시각"),
    ("collab.copy", "Copy", "복사"),
    (
        "collab.idle",
        "Not listening. Start to catch callbacks.",
        "대기 중이 아닙니다. 시작하면 콜백을 받습니다.",
    ),
    (
        "collab.localOnly",
        "Local only: catches callbacks that reach this machine (loopback/lab). Public internet callbacks are not supported yet.",
        "로컬 전용입니다. 이 컴퓨터로 도달하는 콜백만 잡습니다 (loopback/lab). 공개 인터넷 콜백은 아직 미지원입니다.",
    ),
    ("collab.port", "Port", "포트"),
    ("collab.start", "Start", "시작"),
    ("collab.stop", "Stop", "중지"),
    (
        "collab.title",
        "Collaborator (local)",
        "Collaborator (local)",
    ),
    (
        "collab.waiting",
        "Listening. Plant the URL above and wait for a hit.",
        "수신 중입니다. 위 URL을 심고 콜백을 기다리세요.",
    ),
    ("decoder.bytes", "{n} bytes", "{n} 바이트"),
    ("decoder.decode", "Decode", "디코드"),
    ("decoder.encode", "Encode", "인코드"),
    (
        "decoder.invalid",
        "Not valid {fmt} input",
        "유효한 {fmt} 입력이 아닙니다",
    ),
    (
        "decoder.notText",
        "Decoded bytes are not text (UTF-8)",
        "디코드된 바이트가 텍스트(UTF-8)가 아닙니다",
    ),
    (
        "decoder.output",
        "Output appears here",
        "결과가 여기에 표시됩니다",
    ),
    ("decoder.title", "Decoder", "Decoder"),
    ("dev.fps", "FPS", "FPS"),
    ("dev.memory", "Memory", "메모리"),
    ("dev.memory.peak", "Peak", "최고"),
    ("intr.colLength", "Length", "길이"),
    ("intr.colPayload", "Payload", "페이로드"),
    ("intr.colStatus", "Status", "상태"),
    ("intr.colTime", "Time(ms)", "시간(ms)"),
    ("intr.concurrency", "Concurrency", "동시"),
    ("intr.delay", "Delay(ms)", "지연(ms)"),
    ("intr.from", "From", "시작"),
    (
        "intr.markHint",
        "Wrap what varies in § … § (e.g. user=§admin§). Each payload goes into every marked place",
        "변경할 위치를 § … § 로 감싸세요 (예: user=§admin§). 표시한 모든 위치에 같은 값이 들어갑니다",
    ),
    ("intr.modeList", "List", "목록"),
    ("intr.modeRange", "Range", "범위"),
    ("intr.payloads", "Payloads", "페이로드"),
    ("intr.request", "Request", "요청"),
    ("intr.run", "Send", "전송"),
    ("intr.step", "Step", "증분"),
    ("intr.stop", "Stop", "중지"),
    ("intr.title", "Intruder", "Intruder"),
    ("intr.to", "To", "끝"),
    ("mr.add", "Add rule", "규칙 추가"),
    ("mr.header", "Header", "헤더"),
    (
        "mr.hint",
        "Rewrite outgoing requests. Header rules apply to the tab's requests and replays; URL rules apply to replays.",
        "나가는 요청을 다시 씁니다. 헤더 규칙은 탭 요청과 재전송에, URL 규칙은 재전송에 적용됩니다.",
    ),
    ("mr.off", "Off", "끔"),
    ("mr.on", "On", "켬"),
    ("mr.save", "Save rules", "규칙 저장"),
    ("mr.title", "Match & Replace", "Match & Replace"),
    ("mr.url", "URL", "URL"),
    ("mr.urlFilter", "URL filter", "URL 필터"),
    ("palette.open", "Open", "열기"),
    (
        "palette.placeholder",
        "Search panels and tools…",
        "패널과 도구 검색…",
    ),
    ("panel.client", "Client", "Client"),
    (
        "port.panelNotYet",
        "This panel is not available in the Rust app yet.",
        "이 패널은 아직 Rust 앱으로 옮겨지지 않았습니다.",
    ),
    ("scope.exclude", "Exclude", "제외"),
    (
        "scope.excludeHint",
        "Agents and scans never send to these, e.g. example.com/logout*",
        "에이전트와 스캔은 여기에 보내지 않습니다. 예: example.com/logout*",
    ),
    ("scope.include", "Include", "포함"),
    (
        "scope.includeHint",
        "Agents and scans send only to these. Hosts or host/path globs, e.g. *.example.com api.example.com/v1/*",
        "에이전트와 스캔은 여기에만 보냅니다. 호스트 또는 호스트/경로 글로브. 예: *.example.com api.example.com/v1/*",
    ),
    ("scope.save", "Save scope", "스코프 저장"),
    ("scope.title", "Scope", "Scope"),
    ("section.analyze", "Analyze", "분석"),
    ("section.attack", "Attack", "공격"),
    ("section.capture", "Capture", "수집"),
    ("section.panels", "Panels", "패널"),
    ("section.tools", "Tools", "도구"),
    ("seq.collect", "Collect", "수집"),
    (
        "seq.collectTitle",
        "Collect by replaying a request",
        "요청을 반복해 수집",
    ),
    ("seq.collecting", "Collecting…", "수집 중…"),
    ("seq.count", "Count", "개수"),
    ("seq.distinct", "Distinct", "고유"),
    (
        "seq.diversity",
        "Char diversity by position",
        "위치별 문자 다양성",
    ),
    ("seq.entropy", "Entropy", "엔트로피"),
    ("seq.field", "Field", "필드"),
    (
        "seq.flag.duplicates",
        "Duplicate tokens present",
        "중복 토큰이 있습니다",
    ),
    (
        "seq.flag.few",
        "Few samples: collect more",
        "표본이 적습니다. 더 모으세요",
    ),
    ("seq.flag.lowEntropy", "Low entropy", "엔트로피가 낮습니다"),
    (
        "seq.flag.prefix",
        "Large constant prefix",
        "고정 접두사가 깁니다",
    ),
    (
        "seq.flag.sequential",
        "A counter or a time",
        "카운터 또는 시각 값",
    ),
    ("seq.length", "Length", "길이"),
    ("seq.perToken", "Per token", "토큰당"),
    ("seq.prefix", "Const prefix", "고정 접두사"),
    ("seq.times", "× times", "× 횟수"),
    ("seq.title", "Sequencer", "Sequencer"),
    ("seq.tokens", "Tokens", "토큰"),
    (
        "seq.verdict.few",
        "{n} of {enough} tokens, too few to judge",
        "토큰 {n}개. 판정하려면 {enough}개가 필요합니다",
    ),
    ("seq.verdict.none", "No tokens yet", "토큰이 없습니다"),
    (
        "seq.verdict.strong",
        "Predictability: low",
        "예측 가능성 낮음",
    ),
    (
        "seq.verdict.weak",
        "Predictability: high",
        "예측 가능성 높음",
    ),
    ("spaces.count", "{n} Spaces", "스페이스 {n}개"),
    ("spaces.stop", "Stop", "중지"),
    ("spaces.tabs", "{n} tabs", "탭 {n}개"),
    ("traffic.inScopeOnly", "in-scope only", "스코프 내만"),
    ("traffic.sendToIntruder", "Bulk send", "대량 전송"),
];

impl Lang {
    /// `REVER_LANG=ko|en` wins; otherwise the OS locale decides (Korean → ko, else
    /// English), as `detectLang` does with `navigator.language`.
    pub fn detect() -> Self {
        let forced = std::env::var("REVER_LANG")
            .unwrap_or_default()
            .to_lowercase();
        Self::from_locale(&forced)
            .or_else(|| {
                Self::from_locale(&sys_locale::get_locale().unwrap_or_default().to_lowercase())
            })
            .unwrap_or(Lang::En)
    }

    fn from_locale(locale: &str) -> Option<Self> {
        match locale.get(..2)? {
            "ko" => Some(Lang::Ko),
            "en" => Some(Lang::En),
            _ => None,
        }
    }

    /// The string for `key`, or the key itself when it is unknown.
    pub fn t(self, key: &'static str) -> &'static str {
        let lookup = |table: &'static [(&'static str, &'static str, &'static str)]| {
            table
                .binary_search_by(|(k, _, _)| (*k).cmp(key))
                .ok()
                .map(|index| table[index])
        };
        match lookup(STRINGS).or_else(|| lookup(PORT_STRINGS)) {
            Some((_, _, ko)) if self == Lang::Ko && !ko.is_empty() => ko,
            Some((_, en, _)) => en,
            None => key,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_added_string_table_is_in_key_order() {
        // 이진 탐색으로 찾으므로 순서가 어긋난 키는 번역 없이 키 그대로 나온다.
        let keys: Vec<&str> = PORT_STRINGS.iter().map(|(key, _, _)| *key).collect();
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        assert_eq!(keys, sorted);
    }

    #[test]
    fn spaces_tab_count_text_is_in_korean() {
        assert_eq!(Lang::Ko.t("spaces.tabs"), "탭 {n}개");
    }

    #[test]
    fn gives_text_for_language_and_key_for_missing_key() {
        assert_eq!(Lang::En.t("panel.traffic"), "Traffic");
        assert_eq!(Lang::Ko.t("panel.traffic"), "트래픽");
        assert_eq!(
            Lang::Ko.t("port.panelNotYet"),
            "이 패널은 아직 Rust 앱으로 옮겨지지 않았습니다."
        );
        assert_eq!(Lang::Ko.t("no.such.key"), "no.such.key");
    }

    #[test]
    fn dictionaries_are_sorted_by_key() {
        // 이진 탐색의 전제.
        assert!(STRINGS.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(PORT_STRINGS.windows(2).all(|pair| pair[0].0 < pair[1].0));
    }

    #[test]
    fn picks_language_from_locale_string() {
        assert_eq!(Lang::from_locale("ko_kr.utf-8"), Some(Lang::Ko));
        assert_eq!(Lang::from_locale("ko-kr"), Some(Lang::Ko));
        assert_eq!(Lang::from_locale("en_us.utf-8"), Some(Lang::En));
        assert_eq!(Lang::from_locale("ja_jp"), None);
        assert_eq!(Lang::from_locale(""), None);
    }
}
