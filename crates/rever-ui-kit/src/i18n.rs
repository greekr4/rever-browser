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
        "이 보고서에는 실제 자격 증명이 들어 있습니다. 다른 사람에게 보내지 마세요.",
    ),
    ("apiScan.creds.opaque", "opaque value", "불투명 값"),
    (
        "apiScan.creds.outside",
        "issued by a host outside this report",
        "이 보고서 밖의 호스트에서 발급",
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
        "알 수 없음은 이 스캔이 캡처한 응답과 페이지 파일 어디에도 값이 없었다는 뜻입니다. 계산하거나 서명한 값일 수 있습니다. 스캔 전에 발급되거나 저장된 값일 수도 있으며 보고서는 이를 구분하지 않습니다.",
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
        "apiScan.map.endsSession",
        "a link on {page} that ends the session",
        "{page}에 있는, 세션을 끝내는 링크",
    ),
    (
        "apiScan.map.hidden",
        "{n} static file(s) and preflight (OPTIONS) call(s) are left out of this map.",
        "정적 파일과 사전 요청(OPTIONS) {n}개는 이 맵에서 뺐습니다.",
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
        "apiScan.map.leftOutInVain",
        "{n} job(s) for agents did not begin, since the ones before found nothing new: {forms} form(s), {controls} control(s) and {calls} call(s) are left.",
        "앞선 에이전트들이 새 호출을 찾지 못해 에이전트 작업 {n}개를 시작하지 않았습니다. 폼 {forms}개와 요소 {controls}개와 호출 {calls}개가 남았습니다.",
    ),
    (
        "apiScan.map.leftOutLedger",
        "{n} page(s) were left out: the page ledger was full.",
        "페이지 장부가 가득 차서 페이지 {n}개를 넣지 않았습니다.",
    ),
    (
        "apiScan.map.leftOutLimit",
        "Pages that the page limit left out, the first ones: {pages}.",
        "페이지 제한으로 열지 않은 페이지의 앞부분: {pages}.",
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
        "apiScan.map.leftOutTokens",
        "{n} job(s) for agents did not begin, since the scan had used its {max} tokens: {forms} form(s), {controls} control(s) and {calls} call(s) are left.",
        "스캔이 토큰 {max}개를 다 써서 에이전트 작업 {n}개를 시작하지 않았습니다. 폼 {forms}개와 요소 {controls}개와 호출 {calls}개가 남았습니다.",
    ),
    (
        "apiScan.map.leftUnfinished",
        "{n} page(s) were left unfinished: new endpoints still came after {max} actions.",
        "동작 {max}번 뒤에도 새 엔드포인트가 나와서 페이지 {n}개를 끝내지 못했습니다.",
    ),
    (
        "apiScan.map.namedIn",
        "Named by the site, never called: {place}",
        "사이트에 이름만 있고 호출되지 않음: {place}",
    ),
    (
        "apiScan.map.noCommand",
        "{n} endpoint(s) the scan saw on {host} have no command in this map or the export. The Client shelf keeps the newest {max} of a host.",
        "스캔이 {host}에서 본 엔드포인트 {n}개는 이 맵과 CLI 내보내기에 명령이 없습니다. Client 보관함은 호스트마다 최근 {max}개만 둡니다.",
    ),
    ("apiScan.map.noStatus", "no status", "상태 없음"),
    (
        "apiScan.map.none",
        "# API map\n\nNo API endpoint was seen during the scan.\n",
        "# API 맵\n\n스캔 중에 본 API 엔드포인트가 없습니다.\n",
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
        "# API 맵\n\n스캔이 본 것은 정적 파일과 사전 요청뿐이며 숨겼습니다.\n",
    ),
    (
        "apiScan.map.others",
        "## Other hosts\n\nThe pages also called these hosts. They are not mapped:",
        "## 다른 호스트\n\n페이지가 이 호스트도 호출했습니다. 맵에는 넣지 않았습니다:",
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
        "# {host} API 맵",
    ),
    (
        "apiScan.map.toFile",
        "a link on {page} to a file",
        "{page}에 있는, 파일로 가는 링크",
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
    ("apiScan.params.answers", "Status", "상태"),
    ("apiScan.params.body", "body", "본문"),
    ("apiScan.params.calls", "Calls", "호출"),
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
    ("apiScan.params.operation", "Operation", "작업"),
    (
        "apiScan.params.operations",
        "What this address does ({n})",
        "이 주소가 하는 일 ({n}가지)",
    ),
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
    (
        "apiScan.params.standsFor",
        "Stands for {names}",
        "대신하는 이름: {names}",
    ),
    (
        "apiScan.params.standsForCount",
        "Names it stands for: {n}",
        "대신하는 이름: {n}개",
    ),
    (
        "apiScan.params.standsForMore",
        "Stands for {names} and {n} more",
        "대신하는 이름: {names} 외 {n}개",
    ),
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
    ("apimap.hideStatic", "Hide static", "정적 파일 숨기기"),
    ("callKind.call", "call", "호출"),
    ("callKind.download", "download", "다운로드"),
    ("callKind.eventStream", "event stream", "이벤트 스트림"),
    ("callKind.form", "form post", "폼 제출"),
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
        "아직 API 호출이 없습니다. 사이트를 둘러보면 API가 여기에 모입니다.",
    ),
    ("client.export", "Export CLI", "CLI 내보내기"),
    (
        "client.exported",
        "Exported {n} endpoint(s). Copied the API list command to the clipboard.",
        "엔드포인트 {n}개를 내보냈습니다. API 목록 명령을 클립보드에 복사했습니다.",
    ),
    (
        "client.failed.certificate",
        "The certificate of the server cannot be trusted. The request was not sent.",
        "서버 인증서를 신뢰할 수 없어 요청을 보내지 않았습니다.",
    ),
    (
        "client.failed.noHost",
        "There is no server with this name. Check the address.",
        "이 이름의 서버를 찾지 못했습니다. 주소를 확인하세요.",
    ),
    (
        "client.failed.refused",
        "The server refused the connection. Check that it runs and that the port is right.",
        "서버가 연결을 거부했습니다. 서버가 켜져 있는지와 포트가 맞는지 확인하세요.",
    ),
    (
        "client.failed.timedOut",
        "The server did not answer in time.",
        "서버가 제한 시간 안에 응답하지 않았습니다.",
    ),
    ("client.in.body", "body", "본문"),
    ("client.in.path", "path", "경로"),
    ("client.in.query", "query", "쿼리"),
    ("client.in.received", "received", "받음"),
    ("client.in.sent", "sent", "보냄"),
    (
        "client.noMatch",
        "No endpoint matches.",
        "맞는 엔드포인트가 없습니다.",
    ),
    (
        "client.notExported",
        "Not exported: {error}",
        "내보내지 못했습니다: {error}",
    ),
    (
        "client.notSaved",
        "Not saved: {error}",
        "저장하지 못했습니다: {error}",
    ),
    ("client.out", "response", "응답"),
    ("client.required", "required", "필수"),
    ("client.save", "Save request", "요청 저장"),
    ("client.saved", "Saved", "저장한 요청"),
    ("client.search", "Filter endpoints", "엔드포인트 필터"),
    (
        "client.skeleton",
        "No captured call is left. This request is built from the saved structure.",
        "캡처된 호출이 남아 있지 않습니다. 저장된 구조로 만든 요청입니다.",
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
    ("cmd.more", "More", "더 보기"),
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
        "수신하고 있지 않습니다. 시작을 누르면 콜백을 받습니다.",
    ),
    (
        "collab.localOnly",
        "Only callbacks sent from this computer are caught. Callbacks from other devices or the internet are not supported yet.",
        "이 컴퓨터에서 보낸 콜백만 받습니다. 다른 기기나 인터넷에서 오는 콜백은 아직 받지 못합니다.",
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
    ("decoder.bytes", "{n} bytes", "{n}바이트"),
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
    ("effect.read", "read", "읽기"),
    ("effect.unknown", "unknown", "알 수 없음"),
    ("effect.write", "write", "쓰기"),
    ("intr.colLength", "Length", "길이"),
    ("intr.colPayload", "Payload", "페이로드"),
    ("intr.colStatus", "Status", "상태"),
    ("intr.colTime", "Time(ms)", "시간(ms)"),
    ("intr.concurrency", "Concurrency", "동시 요청 수"),
    ("intr.delay", "Delay(ms)", "지연(ms)"),
    ("intr.from", "From", "시작"),
    (
        "intr.markHint",
        "Wrap what varies in § … § (e.g. user=§admin§). Each payload goes into every marked place",
        "변경할 위치를 § … §로 감싸세요 (예: user=§admin§). 표시한 모든 위치에 같은 값이 들어갑니다",
    ),
    ("intr.modeList", "List", "목록"),
    ("intr.modeRange", "Range", "범위"),
    ("intr.payloads", "Payloads", "페이로드"),
    ("intr.request", "Request", "요청"),
    ("intr.run", "Send", "보내기"),
    ("intr.step", "Step", "간격"),
    ("intr.stop", "Stop", "중지"),
    ("intr.title", "Intruder", "Intruder"),
    ("intr.to", "To", "끝"),
    ("mr.add", "Add rule", "규칙 추가"),
    ("mr.header", "Header", "헤더"),
    (
        "mr.hint",
        "Rewrite outgoing requests. Header rules apply to the tab's requests and replays; URL rules apply to replays.",
        "나가는 요청을 고쳐서 보냅니다. 헤더 규칙은 탭의 요청과 다시 보내는 요청에 적용됩니다. URL 규칙은 다시 보내는 요청에만 적용됩니다.",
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
        "This panel is not ready yet.",
        "이 패널은 아직 준비 중입니다.",
    ),
    (
        "report.analysis.calls",
        "Calls a model read in the scripts",
        "모델이 스크립트에서 읽은 호출",
    ),
    (
        "report.analysis.note",
        "Written by a model that read the endpoints, the answers and the scripts. Nothing was sent to test it, so each row is a place to look at and not a finding.",
        "모델이 엔드포인트와 응답과 스크립트를 읽고 적었습니다. 시험하려고 보낸 요청은 없습니다. 각 줄은 발견 항목이 아니라 살펴볼 곳입니다.",
    ),
    (
        "report.analysis.short",
        "Written by a model that only read. Nothing was sent to test it.",
        "모델이 읽기만 하고 적었습니다. 시험하려고 보낸 요청은 없습니다.",
    ),
    (
        "report.analysis.shownBy",
        "Shown by: {quote}",
        "근거: {quote}",
    ),
    ("report.analysis.shows", "What shows it", "근거"),
    ("report.analysis.suspicions", "Suspicions", "의심 항목"),
    (
        "report.analysis.title",
        "Suspected, not tested",
        "시험하지 않은 의심 항목",
    ),
    ("report.analysis.what", "What", "내용"),
    ("report.analysis.why", "Why", "이유"),
    (
        "report.card.earlier",
        "Seen in an earlier session.",
        "이전 세션에서 봤습니다.",
    ),
    (
        "report.card.lastStatus",
        "Last status {n}.",
        "마지막 상태 {n}.",
    ),
    ("report.card.other", "other", "기타"),
    (
        "report.check.access",
        "Another user's data can be read or changed",
        "다른 사용자의 데이터를 읽거나 바꿀 수 있음",
    ),
    (
        "report.check.business_rule",
        "A price, an amount or a step is trusted from the page",
        "가격이나 금액이나 단계를 페이지에서 받은 대로 믿음",
    ),
    (
        "report.check.cors",
        "Another site can read the answer",
        "다른 사이트가 응답을 읽을 수 있음",
    ),
    (
        "report.check.csrf",
        "Another site can send it for a signed in user",
        "로그인한 사용자 대신 다른 사이트가 보낼 수 있음",
    ),
    (
        "report.check.debug",
        "A debug or test path is left in",
        "디버그나 테스트 경로가 남아 있음",
    ),
    (
        "report.check.error_detail",
        "An error shows how the server works",
        "오류에 서버의 동작이 드러남",
    ),
    (
        "report.check.extra_data",
        "Answers with more than the page needs",
        "페이지에 필요한 것보다 많은 데이터를 줌",
    ),
    (
        "report.check.file",
        "A file name or an upload is trusted",
        "파일 이름이나 업로드를 그대로 믿음",
    ),
    (
        "report.check.injection",
        "Input can reach a query or a command",
        "입력이 쿼리나 명령에 들어갈 수 있음",
    ),
    (
        "report.check.mass_assignment",
        "Accepts fields a user must not set",
        "사용자가 정하면 안 되는 필드를 받음",
    ),
    (
        "report.check.no_login",
        "Works without signing in",
        "로그인하지 않아도 동작함",
    ),
    (
        "report.check.open_redirect",
        "Sends the browser to an address from the request",
        "요청에 적힌 주소로 브라우저를 보냄",
    ),
    (
        "report.check.race",
        "A one time action can be repeated at once",
        "한 번만 되어야 할 동작을 동시에 반복할 수 있음",
    ),
    (
        "report.check.rate_limit",
        "Can be tried without a limit",
        "횟수 제한 없이 시도할 수 있음",
    ),
    (
        "report.check.role",
        "A role or a right is taken from the request",
        "역할이나 권한을 요청에서 가져옴",
    ),
    (
        "report.check.secret",
        "A key or a password is in the open",
        "키나 비밀번호가 드러나 있음",
    ),
    (
        "report.check.session",
        "The session or its token is weak",
        "세션이나 토큰이 약함",
    ),
    (
        "report.check.ssrf",
        "The server fetches an address from the request",
        "서버가 요청에 적힌 주소를 불러옴",
    ),
    (
        "report.check.version",
        "Shows the software and its version",
        "소프트웨어와 버전이 드러남",
    ),
    (
        "report.check.xss",
        "Input can come back as script",
        "입력이 스크립트로 돌아올 수 있음",
    ),
    ("report.chip.returns", "returns", "응답"),
    ("report.chip.session", "session", "세션"),
    ("report.cli.command", "Command", "명령"),
    ("report.cli.effect", "Effect", "동작"),
    (
        "report.cli.file.call",
        "Runs one command from a shell. {command}",
        "셸에서 명령 하나를 실행합니다. {command}",
    ),
    (
        "report.cli.file.curl",
        "The script below. One curl line per command.",
        "아래 스크립트입니다. 명령마다 curl 한 줄입니다.",
    ),
    (
        "report.cli.file.json",
        "List commands and flags with {command}.",
        "명령과 플래그의 목록입니다. {command}",
    ),
    (
        "report.cli.file.openapi",
        "The same API as OpenAPI 3.1. Import it into Postman or Insomnia.",
        "같은 API를 OpenAPI 3.1로 적었습니다. Postman이나 Insomnia로 가져올 수 있습니다.",
    ),
    (
        "report.cli.file.secrets",
        "Only when you tick Include my sign-in.",
        "내 로그인 포함을 켰을 때만 있습니다.",
    ),
    ("report.cli.flags", "Flags", "플래그"),
    ("report.cli.none", "none", "없음"),
    (
        "report.cli.note",
        "Each command is one curl line. BASE is the site origin and the flags are placeholders. Captured secrets and cookie values are not in the script. Save the files with Export CLI in the Scan tab.",
        "명령 하나가 curl 한 줄입니다. BASE는 사이트 주소이고 플래그는 자리표시자입니다. 캡처한 비밀 값과 쿠키 값은 스크립트에 없습니다. 파일은 Scan 탭의 CLI 내보내기로 저장하세요.",
    ),
    (
        "report.cli.nothing",
        "No command was compiled for the endpoints of this scan. There is nothing to export.",
        "이 스캔의 엔드포인트로 만든 명령이 없습니다. 내보낼 것이 없습니다.",
    ),
    ("report.cli.request", "Request", "요청"),
    ("report.cli.sessionHeaders", "Session headers", "세션 헤더"),
    ("report.cli.title", "CLI export", "CLI 내보내기"),
    (
        "report.ended.badAnswer",
        "the answer was not the JSON list asked for",
        "답이 요청한 JSON 목록이 아니었습니다",
    ),
    (
        "report.ended.broke",
        "the step stopped on an internal error",
        "내부 오류로 단계가 멈췄습니다",
    ),
    (
        "report.ended.busy",
        "the server of the model cannot answer right now",
        "모델 서버가 지금 답할 수 없습니다",
    ),
    (
        "report.ended.connection",
        "the connection to the model broke",
        "모델 연결이 끊겼습니다",
    ),
    (
        "report.ended.credit",
        "the account of the model has no credit left",
        "모델 계정의 크레딧이 떨어졌습니다",
    ),
    (
        "report.ended.cut",
        "the reply hit the output limit",
        "답변이 모델의 출력 한도에서 잘렸습니다",
    ),
    (
        "report.ended.limit",
        "the model reached its usage limit",
        "모델 사용 한도에 도달했습니다",
    ),
    (
        "report.ended.limitUntil",
        "the model reached its usage limit (resets {when})",
        "모델 사용 한도에 도달했습니다(풀릴 때: {when})",
    ),
    (
        "report.ended.permission",
        "the model asked to run a tool",
        "모델이 도구를 실행하게 해 달라고 했습니다",
    ),
    (
        "report.ended.refused",
        "the model declined this request",
        "모델이 이 요청을 거부했습니다",
    ),
    (
        "report.ended.signIn",
        "the agent is not signed in",
        "에이전트 로그인이 필요합니다",
    ),
    (
        "report.ended.steps",
        "the agent reached its limit of steps for one message",
        "에이전트가 메시지 하나에 쓰는 단계 한도에서 멈췄습니다",
    ),
    (
        "report.ended.stopped",
        "the scan was stopped",
        "스캔을 중지했습니다",
    ),
    (
        "report.ended.timedOut",
        "no answer within {what} seconds",
        "{what}초 안에 답이 없었습니다",
    ),
    (
        "report.ended.tooLong",
        "the conversation is too long for the model",
        "대화가 모델에 너무 깁니다",
    ),
    (
        "report.ended.tool",
        "the model tried to run the tool {what}",
        "모델이 {what} 도구를 실행하려고 했습니다",
    ),
    (
        "report.ended.unanswered",
        "its session ended without an answer",
        "세션이 답 없이 끝났습니다",
    ),
    (
        "report.endpoints.bound",
        "The summary bound was reached before the first call.",
        "첫 호출 전에 요약 한도에 도달했습니다.",
    ),
    (
        "report.endpoints.failed",
        "The summary step ended without one: {why}.",
        "요약 단계가 요약 없이 끝났습니다: {why}.",
    ),
    (
        "report.endpoints.name",
        "The blue name is the command in the CLI export.",
        "파란 이름은 CLI 내보내기의 명령입니다.",
    ),
    (
        "report.endpoints.noSummaries",
        "No summaries. {reason}",
        "요약이 없습니다. {reason}",
    ),
    (
        "report.endpoints.none",
        "No API endpoint was seen during the scan.",
        "스캔 중에 본 API 엔드포인트가 없습니다.",
    ),
    (
        "report.endpoints.notMade",
        "No summaries were made.",
        "요약을 만들지 않았습니다.",
    ),
    (
        "report.endpoints.summary",
        "A summary is what the model read from the path and the field names. It is an inference and not a fact read from the site.",
        "요약은 모델이 경로와 필드 이름을 읽고 추론한 것입니다. 사이트에서 읽은 사실이 아닙니다.",
    ),
    ("report.endpoints.title", "Endpoints", "엔드포인트"),
    ("report.finding", "{n} finding", "발견 {n}개"),
    ("report.findings", "{n} findings", "발견 {n}개"),
    (
        "report.findings.none",
        "No findings were recorded.",
        "기록된 발견 항목이 없습니다.",
    ),
    (
        "report.findings.note",
        "This part is the Markdown report the scan already writes. Its counts are in the overview.",
        "이 부분은 스캔이 쓴 Markdown 보고서입니다. 개수는 개요에 있습니다.",
    ),
    (
        "report.findings.title",
        "Security findings",
        "보안 발견 항목",
    ),
    (
        "report.footer.api",
        "Generated by rever. The API map and the endpoint table come from what the pages called during the scan.",
        "Rever가 만든 보고서입니다. API 맵과 엔드포인트 표는 스캔 중에 페이지가 호출한 내용입니다.",
    ),
    (
        "report.footer.examples",
        "Parameter tables may contain captured examples. Review them before sharing.",
        "파라미터 표에 캡처한 예시 값이 있을 수 있습니다. 공유하기 전에 확인하세요.",
    ),
    (
        "report.footer.noValue",
        "No captured value is in this file.",
        "이 파일에는 캡처한 값이 없습니다.",
    ),
    (
        "report.footer.redTeam",
        "Generated by rever. The API map and the endpoint table come from what the pages called before the scan or during it. Findings come from the scan store.",
        "Rever가 만든 보고서입니다. API 맵과 엔드포인트 표는 스캔 전이나 스캔 중에 페이지가 호출한 내용입니다. 발견 항목은 스캔이 저장한 기록에서 가져옵니다.",
    ),
    (
        "report.footer.source",
        "Found in source lists what the page's scripts name, with every secret masked.",
        "소스에서 찾은 항목은 페이지의 스크립트에 적힌 것이며 비밀 값은 모두 가렸습니다.",
    ),
    (
        "report.footer.summaries",
        "Summaries are model inferences from path and field names.",
        "요약은 모델이 경로와 필드 이름에서 추론한 것입니다.",
    ),
    (
        "report.head.duration",
        "Duration {time}",
        "걸린 시간 {time}",
    ),
    ("report.head.fenceOff", "Safety fence off", "안전장치 꺼짐"),
    ("report.head.fenceOn", "Safety fence on", "안전장치 켜짐"),
    (
        "report.head.generated",
        "Generated {when}",
        "만든 때 {when}",
    ),
    ("report.head.intensity", "Intensity {level}", "강도 {level}"),
    ("report.head.model", "Model {name}", "모델 {name}"),
    ("report.head.pages", "Pages {n}", "페이지 {n}개"),
    ("report.head.purpose", "Purpose API Scan", "목적 API Scan"),
    (
        "report.head.summaries",
        "Summaries by {name}",
        "요약한 모델 {name}",
    ),
    ("report.map.label", "API map of {site}", "{site} API 맵"),
    (
        "report.map.note",
        "Site and host on the left. Path branches in the middle. One row per endpoint on the right. A thicker line means more calls. Click a method to jump to the endpoint.",
        "왼쪽은 사이트와 호스트입니다. 가운데는 경로의 갈래입니다. 오른쪽은 엔드포인트마다 한 줄입니다. 선이 굵을수록 호출이 많습니다. 메서드를 누르면 그 엔드포인트로 갑니다.",
    ),
    ("report.map.title", "API map", "API 맵"),
    (
        "report.name.api",
        "rever API scan report",
        "Rever API Scan 보고서",
    ),
    (
        "report.name.redTeam",
        "rever scan report",
        "Rever Red Team 보고서",
    ),
    ("report.nav.findings", "Findings", "발견 항목"),
    ("report.nav.source", "Source", "소스"),
    ("report.nav.suspected", "Suspected", "의심 항목"),
    (
        "report.overview.api",
        "The site made {n} API calls to {hosts}.",
        "사이트가 {hosts}에 API를 {n}번 호출했습니다.",
    ),
    (
        "report.overview.apiOne",
        "The site made {n} API call to {hosts}.",
        "사이트가 {hosts}에 API를 {n}번 호출했습니다.",
    ),
    (
        "report.overview.redTeam",
        "The report lists {endpoints} of {hosts}. The pages called them {times}, before the scan or during it.",
        "이 보고서에는 {hosts}의 {endpoints}가 있습니다. 페이지가 스캔 전이나 스캔 중에 {times} 호출했습니다.",
    ),
    (
        "report.overview.repeat",
        "{n} record repeats a finding and is not counted.",
        "기록 {n}개는 같은 발견 항목이라 세지 않았습니다.",
    ),
    (
        "report.overview.repeats",
        "{n} records repeat a finding and are not counted.",
        "기록 {n}개는 같은 발견 항목이라 세지 않았습니다.",
    ),
    ("report.overview.time", "{n} time", "{n}번"),
    ("report.overview.times", "{n} times", "{n}번"),
    ("report.overview.title", "Overview", "개요"),
    (
        "report.place.inline",
        "{path} line {n} (inline script {script})",
        "{path} {n}번째 줄 (인라인 스크립트 {script})",
    ),
    ("report.place.line", "{path} line {n}", "{path} {n}번째 줄"),
    ("report.source.commented", "commented out", "주석 처리됨"),
    ("report.source.constants", "URL constants", "URL 상수"),
    (
        "report.source.empty",
        "The scripts name nothing more.",
        "스크립트에 적힌 것이 더 없습니다.",
    ),
    ("report.source.inTraffic", "in traffic", "트래픽에 있음"),
    ("report.source.masked", "Masked value", "가린 값"),
    ("report.source.near", "Near path", "가까운 경로"),
    (
        "report.source.note",
        "Read from the page's scripts and its inline scripts without running them. No model was used. These rows are not captured calls and are not in the API map. {unsent} marks a call the scan did not send in this session. Secrets are masked.",
        "페이지의 스크립트와 인라인 스크립트를 실행하지 않고 읽었습니다. 모델은 쓰지 않았습니다. 이 줄은 캡처한 호출이 아니며 API 맵에 없습니다. {unsent} 표시는 이번 세션에서 스캔이 보내지 않은 호출입니다. 비밀 값은 가렸습니다.",
    ),
    ("report.source.noteColumn", "Note", "메모"),
    ("report.source.param", "Parameter", "파라미터"),
    (
        "report.source.params",
        "Parameters named only in comments",
        "주석에만 있는 파라미터",
    ),
    (
        "report.source.pathOnly",
        "path in traffic (method not known)",
        "경로만 트래픽에 있음 (메서드 모름)",
    ),
    ("report.source.secrets", "Secrets", "비밀 값"),
    ("report.source.seen", "Seen", "확인"),
    ("report.source.sockets", "WebSocket URLs", "웹소켓 URL"),
    (
        "report.source.title",
        "Found in source",
        "소스에서 찾은 항목",
    ),
    ("report.source.unsent", "not sent", "보내지 않음"),
    ("report.source.value", "Value", "값"),
    ("report.tile.calls", "Calls", "호출"),
    ("report.tile.confirmed", "Confirmed", "확인됨"),
    ("report.tile.reads", "Reads", "읽기"),
    ("report.tile.recon", "Recon", "Recon"),
    (
        "report.tile.summarized",
        "Endpoints summarized",
        "요약한 엔드포인트",
    ),
    ("report.tile.toVerify", "To verify", "확인 필요"),
    ("report.tile.writes", "Writes", "쓰기"),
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
        "에이전트와 스캔은 여기에만 보냅니다. 호스트나 호스트/경로를 적으세요. *를 쓸 수 있습니다. 예: *.example.com api.example.com/v1/*",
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
    ("traffic.inScopeOnly", "in-scope only", "스코프 내 트래픽만"),
    (
        "traffic.sendToIntruder",
        "Send to Intruder",
        "Intruder로 보내기",
    ),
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

/// The first lines a host gives for an import it could not run, each a locale key.
pub const HOST_ERROR_CODES: [&str; 8] = [
    "import.notInstalled",
    "import.noProfile",
    "import.keyNotFound",
    "import.keychainDenied",
    "import.dbUnreadable",
    "import.unsupportedDb",
    "import.unsupportedBrowser",
    "import.privacyDenied",
];

/// Why an import did not run. The host's first line is a locale key, or a text that is kept
/// short enough for every import view.
pub fn import_error(error: Option<&str>, lang: Lang) -> String {
    let line = error
        .and_then(|message| message.split(['\r', '\n']).next())
        .unwrap_or_default()
        .trim();
    if line.is_empty() {
        return lang.t("import.failed").to_owned();
    }
    if let Some(code) = HOST_ERROR_CODES.iter().find(|code| **code == line) {
        return lang.t(code).to_owned();
    }
    let mut text = line.to_owned();
    if let Some(home) = std::env::home_dir()
        && let Some(home) = home.to_str().filter(|path| path.len() > 1)
    {
        text = text.replace(home, "~");
    }
    text.chars().take(160).collect()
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
            "이 패널은 아직 준비 중입니다."
        );
        assert_eq!(Lang::Ko.t("no.such.key"), "no.such.key");
    }

    type Entry = (&'static str, &'static str, &'static str);

    fn every_entry() -> impl Iterator<Item = Entry> {
        STRINGS.iter().chain(PORT_STRINGS).copied()
    }

    /// Names that are the same in Korean: tools, protocols, formats and levels.
    const SAME_NAMES: &[&str] = &[
        "Access",
        "CLI",
        "Client",
        "Collaborator (local)",
        "Comparer",
        "Decoder",
        "FPS",
        "Intruder",
        "Match & Replace",
        "Recon",
        "Red Team",
        "Reversing",
        "Scope",
        "Sequencer",
        "URL",
        "WASM",
        "WAT",
        "localStorage",
        "sessionStorage",
        "🛡 Red Team",
    ];

    /// Whether the Korean of an entry is missing or only its English: not one Korean letter.
    fn is_a_copy((_, en, ko): Entry) -> bool {
        // What is only a place for a value has no words.
        let has_words = en
            .split(['{', '}'])
            .step_by(2)
            .any(|text| text.contains(char::is_alphabetic));
        let korean = ko.contains(|c| ('가'..='힣').contains(&c));
        !korean && has_words && !SAME_NAMES.contains(&en)
    }

    #[test]
    fn no_korean_text_is_only_a_copy_of_the_english_one() {
        let copies: Vec<&str> = every_entry()
            .filter(|entry| is_a_copy(*entry))
            .map(|(key, ..)| key)
            .collect();
        assert!(copies.is_empty(), "no Korean of its own: {copies:?}");
        assert!(is_a_copy(("traffic.new", "Clear {n}", "Clear {n}")));
        assert!(is_a_copy(("traffic.new", "Clear", "")));
        assert!(is_a_copy(("traffic.new", "Clear {n}", "Clear: {n}.")));
        assert!(!is_a_copy(("traffic.new", "Clear", "지우기")));
        assert!(!is_a_copy(("traffic.new", "{name}: {n}", "{name}: {n}")));
    }

    #[test]
    fn every_name_that_may_be_the_same_is_in_use() {
        let same: Vec<Entry> = every_entry().filter(|(_, en, ko)| en == ko).collect();
        for name in SAME_NAMES {
            assert!(same.iter().any(|(_, en, _)| en == name), "{name}");
        }
    }

    #[test]
    fn no_text_has_a_dash_or_a_middle_dot() {
        let with_one: Vec<&str> = every_entry()
            .filter(|(_, en, ko)| [en, ko].iter().any(|text| text.contains(['—', '–', '·'])))
            .map(|(key, ..)| key)
            .collect();
        assert!(with_one.is_empty(), "{with_one:?}");
    }

    #[test]
    fn a_thing_has_one_korean_word_in_every_panel() {
        // The word that lost, and the one in use.
        for (lost, word) in [
            ("Traffic", "트래픽"),
            ("구글", "Google"),
            ("레드팀", "Red Team"),
            ("재전송", "다시 보내기"),
            ("리포트", "보고서"),
            ("저장소", "스토리지"),
            ("키체인", "Keychain"),
            ("지도", "맵"),
        ] {
            let with_it: Vec<&str> = every_entry()
                .filter(|(_, _, ko)| ko.contains(lost))
                .map(|(key, ..)| key)
                .collect();
            assert!(with_it.is_empty(), "{lost} is {word}: {with_it:?}");
        }
        for same in [
            [
                "chat.send",
                "repeater.send",
                "panel.wsSender.send",
                "intr.run",
            ]
            .as_slice(),
            &["repeater.sending", "panel.wsSender.sending"],
            &["handoff.deny", "perm.reject"],
            &["macro.removeStep", "wsRepeater.removeStep"],
        ] {
            let words: Vec<&str> = same.iter().map(|key| Lang::Ko.t(key)).collect();
            assert!(words.iter().all(|word| *word == words[0]), "{words:?}");
        }
        for lang in [Lang::En, Lang::Ko] {
            let button = lang.t("traffic.sendToIntruder");
            assert!(button.contains(lang.t("cmd.intruder")), "{button}");
        }
    }

    #[test]
    fn a_report_without_tools_says_that_revb_was_missing() {
        for lang in [Lang::En, Lang::Ko] {
            let text = lang.t("scan.report.toolsUnavailable");
            assert!(text.contains("revb") && !text.contains("node"), "{text}");
        }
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
