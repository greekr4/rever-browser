use super::endpoints::path_of;

/// The severity the checklist names for a machine check, by its id.
pub(super) fn severity_of_check(check: &str) -> &'static str {
    CHECKS
        .iter()
        .find(|c| c.id == check)
        .map_or("medium", |c| c.severity)
}

// ── Per-endpoint checklist (port of ai/redteam-categories.ts) ────────────────

pub(super) struct VulnCheck {
    pub(super) id: &'static str,
    owasp: &'static str,
    pub(super) severity: &'static str,
    check: &'static str,
}

pub(super) const CHECKS: &[VulnCheck] = &[
    VulnCheck {
        id: "broken_auth",
        owasp: "API2:Broken Authentication",
        severity: "high",
        check: "noauth_probe({ requestId }) 를 1회 실행한다 — 캡처 요청을 raw 소켓으로 (1) 오너 세션(파티션에서 자동) (2) 쿠키 없이 두 번 보내, 쿠키 없이도 같은 보호 리소스가 오면 인증 우회 확정(high). replay_request 로 Cookie 를 비워도 httpOnly 세션은 credentials:include 로 재첨부되어 \"무인증 200\" 오탐이 나므로, 반드시 noauth_probe 를 쓴다. loopback/lab 게이트.",
    },
    VulnCheck {
        id: "access_control",
        owasp: "API5:Broken Function Level Authorization",
        severity: "high",
        check: "사용자에게 401 이나 403 을 준 주소가 있으면 refused_path_probe({ baseUrl }) 를 1회 실행한다 — 그 주소들을 대소문자와 빗금과 점과 코드로 쓴 글자가 다른 열 가지 표기로 다시 묻는다. 거절이 표기에만 걸려 있으면 다른 표기가 200 을 받아 접근 통제 우회 확정(high).",
    },
    VulnCheck {
        id: "idor",
        owasp: "API1:BOLA/IDOR",
        severity: "high",
        check: "객체 id(경로 UUID/숫자 또는 쿼리 id)로 접근하는 인증 리소스면 idor_probe({ requestId }) 를 1회 실행한다 — 대체 테넌트 세션으로 소유자 요청을 재생해, 익명은 거부되는데 다른 테넌트가 같은 리소스를 읽으면 BOLA/IDOR 확정(high/critical). 익명도 같은 리소스를 주면 그건 BOLA 가 아니라 공개 노출(broken auth)이니 그렇게 기록.",
    },
    VulnCheck {
        id: "xss",
        owasp: "WSTG-INPV:Reflected XSS",
        severity: "medium",
        check: "반사되는 파라미터(쿼리 또는 폼 바디)를 § 로 표시하고 payload_probe({ requestId }) 로 반사형 XSS 를 확인한다. 응답에 페이로드가 이스케이프 없이 반사되면 보고.",
    },
    VulnCheck {
        id: "ssti",
        owasp: "WSTG-INPV:Server-Side Template Injection",
        severity: "high",
        check: "ssti_probe({ requestId, param }) 를 1회 실행한다 — Velocity/Freemarker/Jinja/ERB/Thymeleaf/Razor 를 한 번에 시험한다. 한 엔진이라도 산술을 평가하면 SSTI 확정: severity:\"critical\" 로 올려 보고한다. {{7*7}}/${7*7} 리터럴 반사는 기각 근거가 아니다.",
    },
    VulnCheck {
        id: "cmdi",
        owasp: "WSTG-INPV:OS Command Injection",
        severity: "critical",
        check: "cmd_probe({ requestId, param }) 를 1회 실행한다 — quote break/;/|/backtick/$() 컨텍스트를 한 번에 시험한다. 셸이 nonce 산술을 계산해 돌려보내면 커맨드 인젝션 확정: RCE 급.",
    },
    VulnCheck {
        id: "sqli",
        owasp: "WSTG-INPV:SQL Injection",
        severity: "critical",
        check: "sqli_probe({ requestId, param }) 를 1회 실행한다 — quote 에러 시그니처와 boolean 산술 차등을 한 번에 시험한다. sqli:true 이면 SQL 인젝션 확정: critical. DB 이름이나 DB 고유 형식의 에러가 따옴표를 넣었을 때만 나오거나 응답 차이가 반복해도 조건을 따라갈 때만 true 다.",
    },
    VulnCheck {
        id: "nosqli",
        owasp: "WSTG-INPV:NoSQL / Cypher Injection",
        severity: "critical",
        check: "nosqli_probe({ requestId, param }) 를 1회 실행한다 — 백엔드가 Mongo/Neo4j 로 보이면 sqli_probe 대신 이것을 쓴다. param[$ne] 와 param[$eq] 의 차이가 반복해도 조건을 따라가는지와 드라이버 에러 시그니처로 판정한다.",
    },
    VulnCheck {
        id: "pathwrite",
        owasp: "WSTG-ATHZ:Path Traversal / Arbitrary File Write",
        severity: "critical",
        check: "저장-후-표시형 폼에서 값이 서버 파일명이 될 만한 필드(name/customer/filename/title 류)를 param 으로 path_write_probe({ requestId, param }) 를 1회 실행한다. arbitraryWrite:true 일 때만 임의 파일 쓰기 확정이다: critical. ../ 이름 마커가 한 번 안 보인 것만으로는 기록하지 않는다.",
    },
    VulnCheck {
        id: "crlf",
        owasp: "WSTG-INPV:CRLF/Header Injection",
        severity: "medium",
        check: "crlf_test({ requestId }) 로 헤더 주입을 1회 확인한다.",
    },
    VulnCheck {
        id: "oauth",
        owasp: "WSTG-ATHN:OAuth2/OIDC Misconfiguration",
        severity: "high",
        check: "OAuth2/OIDC 요청(/authorize 또는 /token)이면 oauth_probe({ requestId }) 를 1회 실행한다 — 캡처 요청의 쿼리와 바디를 오프라인으로 읽어 redirect_uri 위험(평문 http 또는 와일드카드), state 누락/취약(CSRF), 공개 클라이언트 코드 흐름의 PKCE 누락, 프래그먼트 토큰(암시적/하이브리드 흐름), 프런트채널 client_secret 유출, scope 과다를 판정한다. loopback/lab 타겟일 때만 공격자 redirect_uri 로 변형 1회를 보내 수락 여부(계정 탈취)를 확인한다. vulnerable:true 이면 확정, scope 과다는 candidate 로만 둔다.",
    },
    VulnCheck {
        id: "ssrf",
        owasp: "API7:SSRF",
        severity: "high",
        check: "URL 류 파라미터(url/uri/dest/target/fetch/feed/proxy/webhook/host/port/image/src 등)이고 그 값이 서버가 가져오는 URL 이면 ssrf_probe({ requestId, param }) 를 1회 실행한다. 값이 서버가 가져오는 URL 인지 먼저 오프라인으로 판정해 candidate 로 두고, loopback/lab 타겟에서만 파라미터를 내부/메타데이터 주소(169.254.169.254, 127.0.0.1, [::1])로 바꿔 raw 소켓으로 재생하고 양성 조작 외부 control 과 비교한다. 확인은 오직 애플리케이션 자신의 응답에서만 읽는다(내부 콘텐츠 반사, control 대비 뚜렷한 상태 차이, 내부 fetch 를 드러내는 오류). 신호는 승격 전에 재현한다. collaborator 나 콜백 서버 같은 대역 외 수단은 절대 쓰지 않는다. 운영 타겟이면 내부 요청을 전송하지 않고 candidate 로만 기록한다. open_redirect 와 구분한다: 오픈리다이렉트는 3xx Location 으로 브라우저를 외부로 보내는 것이고 SSRF 는 서버가 값을 직접 가져오는 것이라 payload 를 반사만 하는 3xx 는 SSRF 신호가 아니다. 내부 fetch 가 응답에서 확인되면 high 로 vulnerable:true 확정하고 finding_add 한다. (endpoint, param) 로 중복을 제거한다.",
    },
    VulnCheck {
        id: "cors",
        owasp: "WSTG-CLNT:CORS Misconfiguration",
        severity: "high",
        check: "응답에 Access-Control-Allow-Origin 헤더가 있던 엔드포인트면 cors_probe({ requestId }) 를 1회 실행한다. 캡처된 응답 헤더를 오프라인으로 먼저 판정하고(특정 비자기 오리진 반영, null 오리진, 자격증명과 함께 온 와일드카드), 이어서 조작한 공격자 Origin 으로 요청을 1회만 보내 임의 오리진이 ACAO 에 반영되고 ACAC 가 true 인지 확인한다. 임의 오리진 반영에 자격증명까지 허용되면 자격증명 크로스 오리진 읽기로 high 확정이다. 한 번의 전송은 다른 액티브 프로브와 같은 capture-not-send 펜스를 지나므로 loopback/lab 이 아니면 상태 변경 요청은 전송되지 않고 기록만 된다.",
    },
    VulnCheck {
        id: "open_redirect",
        owasp: "WSTG-CLNT:Open Redirect",
        severity: "medium",
        check: "리다이렉트 류 파라미터(url/next/return/returnUrl/redirect/redirect_uri/callback/dest/continue/u)면 open_redirect_probe({ requestId, param }) 를 1회 실행한다. 파라미터를 공격자 출처로 바꿔 raw 소켓으로 1회 재생해(리다이렉트를 따라가지 않아 브라우저가 실제로 외부로 가지 않고 Location 이 그대로 보인다) 응답의 3xx Location 또는 meta refresh 또는 JS location 할당이 외부 출처로 보내면 vulnerable:true 로 오픈리다이렉트 확정: finding_add 로 medium 보고(피싱, 그리고 이 경로가 code/token 을 실으면 OAuth 토큰 탈취 연계). 값이 반사되기만 하고 외부로 따라가지는 않으면 candidate 로만 두고 확정하지 않는다. (endpoint, param) 로 중복을 제거한다.",
    },
    VulnCheck {
        id: "lfi",
        owasp: "WSTG-ATHZ:LFI/Path Traversal",
        severity: "high",
        check: "파일/경로 파라미터가 § 마커로 지정되면 lfi_probe 로 경로 traversal 을 1회 확인한다.",
    },
    VulnCheck {
        id: "jwt",
        owasp: "WSTG-SESS:JWT Weaknesses",
        severity: "high",
        check: "요청이 Authorization Bearer 나 바디에 JWT(eyJ 로 시작하는 3분절 토큰)를 담고 있으면 jwt_probe({ requestId }) 를 1회 실행한다. 캡처된 토큰을 오프라인으로만 분석하고 아무것도 전송하지 않으므로 loopback/lab 게이트와 무관하게 동작한다. alg 가 none 이거나 비어 있으면 서명 스트리핑 critical, HS256 계열은 내장 약한 시크릿 사전으로 오프라인 HMAC 검사를 하고 하나라도 맞으면 시크릿 복구 critical 로 확정한다. kid 경로 traversal 과 jku/x5u 외부 키 URL 과 내장 jwk 헤더와 exp 누락이나 과도하게 긴 수명과 민감한 클레임은 candidate 다. HMAC 토큰의 키 혼동은 같은 사이트에 공개키나 비대칭 토큰이 보일 때만 candidate 다. 토큰 발견은 사이트마다 토큰 종류별로 한 건이다.",
    },
    VulnCheck {
        id: "graphql",
        owasp: "API8:GraphQL Misconfiguration",
        severity: "medium",
        check: "GraphQL 엔드포인트(/graphql 경로이거나 바디가 GraphQL 오퍼레이션)면 graphql_probe({ requestId }) 를 1회 실행한다. 캡처된 응답에 introspection 스키마가 있으면 오프라인으로 먼저 판정하고(introspection 노출, 위험 오퍼레이션 recon, 민감 필드 authz 후보), 이어서 작은 액티브 읽기를 보낸다. introspection 쿼리(graphql_introspect 재사용), __typename 을 여러 번 alias 한 요청 1회(서버가 전부 실행하면 alias/batch 제한 없음 후보), 적당히 중첩한 쿼리 1회(depth/cost 오류 없이 통과하면 depth 제한 없음 후보). 모든 전송은 다른 액티브 프로브와 같은 capture-not-send 펜스를 지나므로 loopback/lab 이 아니면 상태 변경 요청은 전송되지 않고 기록만 된다. GraphQL 기법은 Claude-BugHunter(CC-BY-4.0)에서 가져왔다.",
    },
    VulnCheck {
        id: "race",
        owasp: "WSTG-BUSL:Race Condition / TOCTOU",
        severity: "high",
        check: "쿠폰·잔액이체·투표·한정구매처럼 1회만 적용돼야 하는 상태변경 엔드포인트면 race_probe({ requestId }) 를 1회 실행한다. 같은 요청을 동시에 여러 번 발사하고 잔액이나 개수나 목록이 두 번 이상 바뀐 흔적이 있을 때만 vulnerable:true 다. 성공 응답이 여러 건인 것만으로는 candidate 다. 동시발사는 loopback/lab 타겟에서만 작동하고 운영 타겟이면 전송 없이 미검증으로 기록한다.",
    },
    VulnCheck {
        id: "file_upload",
        owasp: "WSTG-BUSL:Unrestricted File Upload",
        severity: "high",
        check: "multipart/form-data 파일 업로드면 file_upload_probe({ requestId }) 를 1회 실행한다. 오프라인으로 캡처된 파일 파트(파일명, 파트 Content-Type)의 위험 타입(.php/.jsp/.aspx/.svg/.html 류)과 응답의 저장 경로 노출을 먼저 판정하고, loopback/lab 타겟이면 우회 변형을 한 번에 하나씩 재전송한다(이중 확장자 file.php.jpg, 널바이트 file.php%00.jpg, .php 본문에 image/jpeg 미스매치, 스크립트가 든 .svg, 대소문자 .pHp). 서버가 2xx 로 수락하고 저장 파일이 다시 서빙되면 실행형/스크립트 타입은 RCE 또는 저장형 XSS 로 vulnerable:true 확정(critical/high). 전송은 cors/noauth 와 같은 capture-not-send 펜스를 지나 운영 타겟이면 기록만 한다. (endpoint) 로 중복을 제거한다. 파일명이 서버 파일명이 되는 param traversal 은 path_write_probe 가 담당하니 중복하지 않는다. 기법은 Claude-BugHunter(CC-BY-4.0)에서 가져왔다.",
    },
    VulnCheck {
        id: "host_header",
        owasp: "WSTG-CONF:Host Header Injection",
        severity: "high",
        check: "host_header_probe({ requestId }) 를 1회 실행한다. 캡처 응답에서 요청 호스트가 Location/절대 URL/재설정 링크로 반영되는지 보고, loopback/lab 에서는 X-Forwarded-Host: evil.example 와 Host: evil.example 변형을 raw 소켓으로 1회씩 재생한다. 공격자 호스트가 비밀번호 재설정류 URL 로 반영되면 리셋 링크 포이즈닝(high), 일반 반영은 medium 후보다. 캐시나 메일로 다른 사용자에게 닿는 것을 확인했을 때만 finding_add 한다.",
    },
    VulnCheck {
        id: "csrf",
        owasp: "WSTG-SESS:CSRF",
        severity: "medium",
        check: "쿠키를 싣는 상태 변경 폼 요청(POST/PUT/PATCH/DELETE 이고 본문이 urlencoded/multipart)이면 csrf_probe({ requestId }) 를 1회 실행한다. 캡처 요청과 Set-Cookie 응답을 오프라인으로 읽어 anti-CSRF 토큰 부재(body/query 의 csrf/xsrf/_token/authenticity_token 필드나 X-CSRF-Token 헤더가 없음)와 세션 쿠키의 SameSite(Strict 면 방어되어 보고 안 함, Lax 면 크로스사이트 POST 가 막혀 low, None 이나 누락이면 심각도 상승)를 판정한다. 이어서 loopback/lab 에서만 크로스사이트 Origin 에 Referer 없이 1회 재생해 서버가 여전히 2xx 로 응답하면 Origin/Referer 미검증으로 CSRF 확정(vulnerable:true, medium/high). 캡처되지 않으면 candidate 로 두고 (endpoint) 로 중복 제거한다. CSRF 기법은 Claude-BugHunter(CC-BY-4.0)에서 가져왔다.",
    },
    VulnCheck {
        id: "cache_poison",
        owasp: "WSTG-CONF:Web Cache Poisoning",
        severity: "high",
        check: "캐시 가능한 GET 엔드포인트면 cache_poison_probe({ requestId }) 를 1회 실행한다. 캡처 응답이 공유 캐시 대상인지(Cache-Control public/s-maxage, Age, X-Cache/CF-Cache-Status HIT, Via/CDN 헤더) 그리고 언키드 요청 헤더(X-Forwarded-Host, X-Forwarded-Scheme, X-Forwarded-Proto, X-Host, X-Original-URL, X-Rewrite-URL)가 본문이나 Location 에 반영되는지 오프라인으로 먼저 판정한다. 캐시 가능하면서 반영되면 medium 후보다. loopback/lab 에서는 언키드 헤더에 공격자 마커와 캐시 버스터 쿼리를 넣어 1회 보내 응답이 마커를 반영하고 캐시 가능한지 확인하고, 이어서 같은 캐시 키로 깨끗한 요청을 1회 보내 그 응답이 오염된 마커를 돌려받으면 웹 캐시 포이즈닝 high 확정이다(vulnerable:true). 두 번의 요청만 보내고 스윕하지 않는다. (endpoint, header) 로 중복을 제거한다. 기법은 Claude-BugHunter(CC-BY-4.0)에서 가져왔다.",
    },
    VulnCheck {
        id: "xxe",
        owasp: "WSTG-INPV:XML External Entity",
        severity: "high",
        check: "XML/SOAP 를 받는 엔드포인트(Content-Type 이 application/xml, text/xml, application/soap+xml, +xml 이거나 바디가 XML 선언/DOCTYPE/SOAP 엔벨로프로 시작)면 xxe_probe({ requestId }) 를 1회 실행한다. 인밴드 전용이다(콜라보레이터 미구축이라 아웃오브밴드 유출은 시도하지 않는다). 존재하지 않는 로컬 파일을 가리키는 외부 엔티티 탐지 페이로드를 1회 보내 응답이 그 파일 이름이 든 오류나 외부 엔티티 로드 실패 오류를 돌려주면 외부 엔티티 해석 후보(high candidate). loopback/lab 타겟이면 /etc/passwd 읽기 페이로드를 1회 더 보내 시그니처가 돌아오면 인밴드 파일 읽기 확정(critical). 두 전송 모두 다른 액티브 프로브와 같은 capture-not-send 펜스를 지나므로 loopback/lab 이 아니면 상태 변경 요청은 전송되지 않고 기록만 된다. DOCTYPE 거부 오류는 하드닝된 파서로 보고 vulnerable 로 올리지 않는다. XXE 기법은 Claude-BugHunter(CC-BY-4.0)에서 가져왔다.",
    },
    VulnCheck {
        id: "websocket",
        owasp: "WSTG-CLNT:WebSocket (CSWSH)",
        severity: "high",
        check: "WebSocket 핸드셰이크(ws:// 또는 wss:// 엔드포인트)면 websocket_probe({ requestId }) 를 1회 실행한다. 캡처된 핸드셰이크를 오프라인으로 읽어 판정한다. 자격증명 쿠키가 붙은 핸드셰이크가 교차 사이트 또는 없는 Origin 으로도 101 로 완료되어 Origin 검증 흔적이 없으면 교차 사이트 WebSocket 하이재킹(CSWSH) 후보(high), 쿠키나 토큰을 평문 ws:// 로 보내는 것은 페이지가 https 이거나 호스트가 이 컴퓨터가 아닐 때만 전송에 대한 참고(low)이고 아무것도 증명하지 않는다, URL 쿼리에 인증 토큰이 들어 있으면 medium 이다. loopback/lab 타겟이면 교차 사이트 Origin 과 캡처 쿠키로 업그레이드를 1회 보내 서버가 101 로 완료하면 CSWSH 를 확정(vulnerable:true)한다. 한 번의 전송은 다른 액티브 프로브와 같은 capture-not-send 펜스를 지난다. 엔드포인트로 중복을 제거한다. 기법은 Claude-BugHunter(CC-BY-4.0)에서 가져왔다.",
    },
    VulnCheck {
        id: "http_smuggling",
        owasp: "WSTG-INPV:HTTP Request Smuggling",
        severity: "critical",
        check: "프록시/CDN 체인 뒤 HTTP/1.1 엔드포인트면 http_smuggling_probe({ requestId }) 를 1회 실행한다. 캡처 응답의 Via/X-Cache/Server 로 프록시 전제 조건을 오프라인으로 먼저 확인하고(그 자체는 취약점 아님), loopback/lab 타겟에서만 CL.TE 와 TE.CL 차등 타이밍 프로브를 raw 소켓으로 보낸다. 프런트엔드와 백엔드가 바디 길이를 다르게 해석해 백엔드가 오지 않는 바이트를 기다려 생기는 지연을, 제어 요청 대비 그리고 반복 간 재현될 때만 desync 로 판정한다. 재현된 타이밍 차등이면 vulnerable:true(critical), 단발/불안정 지연이면 candidate 로만 둔다. desync 는 다른 사용자 요청을 오염시킬 수 있어 운영 타겟에는 전송하지 않고 미검증으로 기록한다. 기법은 PortSwigger/Albinowax 공개 연구 기준이다.",
    },
];

/// Whether an endpoint looks auth / reset-related by its path: the narrow matcher
/// for `host_header`. A reset / login / verify flow is where a reflected Host
/// becomes reset-link poisoning or account takeover.
pub(super) fn is_auth_endpoint(url: &str) -> bool {
    let path = path_of(url).to_ascii_lowercase();
    ["login", "reset", "forgot", "password", "account", "verify"]
        .iter()
        .any(|keyword| path.contains(keyword))
}

/// Redirect-like parameter names (narrower than SSRF's URL-bearing set): only the ones
/// that carry a post-action navigation target, so the open-redirect matcher
/// attaches to a redirect flow and not to every URL-shaped parameter.
fn is_redirect_param(name: &str) -> bool {
    let letters = name.chars().filter(char::is_ascii_alphanumeric);
    let name: String = letters.map(|c| c.to_ascii_lowercase()).collect();
    let name = ["url", "uri", "to"]
        .iter()
        .find_map(|end| name.strip_suffix(end).filter(|name| !name.is_empty()))
        .unwrap_or(&name);
    matches!(
        name,
        "url"
            | "next"
            | "return"
            | "redirect"
            | "callback"
            | "dest"
            | "destination"
            | "continue"
            | "forward"
            | "go"
            | "goto"
            | "back"
            | "u"
    )
}

/// Whether a parameter can say where the browser goes next: its name says so, or the pages send
/// an address in it.
pub(super) fn leads_on(name: &str, value: &str) -> bool {
    let is_address = ["/", "http://", "https://"]
        .iter()
        .any(|start| value.starts_with(start));
    is_redirect_param(name) || is_address
}

fn is_file_param(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "file"
            | "filename"
            | "path"
            | "template"
            | "page"
            | "doc"
            | "document"
            | "include"
            | "view"
            | "download"
            | "read"
            | "load"
    )
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.as_bytes()
            .iter()
            .enumerate()
            .all(|(at, b)| matches!(at, 8 | 13 | 18 | 23) && *b == b'-' || b.is_ascii_hexdigit())
}

pub(super) fn query_pairs(url: &str) -> Vec<(String, String)> {
    url::Url::parse(url)
        .map(|parsed| {
            parsed
                .query_pairs()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn has_id_param(url: &str) -> bool {
    let segs_have_id = path_of(url)
        .split('/')
        .filter(|s| !s.is_empty())
        .any(|s| s.chars().all(|c| c.is_ascii_digit()) || is_uuid(s));
    if segs_have_id {
        return true;
    }
    query_pairs(url).iter().any(|(k, v)| {
        let key = k.to_ascii_lowercase();
        let key_id = |name: &str| {
            name.split('_').next_back().is_some_and(|last| {
                matches!(
                    last,
                    "id" | "uid" | "uuid" | "user" | "account" | "order" | "pid" | "no" | "seq"
                )
            })
        };
        key_id(&key) || v.chars().all(|c| c.is_ascii_digit()) || is_uuid(v)
    })
}

/// Which active checks apply to one endpoint, by the cheap URL heuristics of
/// the TypeScript `classify`.
pub(super) fn checks_for(method: &str, url: &str) -> Vec<&'static VulnCheck> {
    let params = query_pairs(url);
    let names: Vec<&str> = params.iter().map(|(k, _)| k.as_str()).collect();
    let body_method = matches!(
        method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH"
    );
    let reflectable = !names.is_empty() || body_method;
    let path = path_of(url);
    let path_names: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

    let mut picked: Vec<&VulnCheck> = Vec::new();
    let push = |picked: &mut Vec<&'static VulnCheck>, id: &str| {
        if let Some(check) = CHECKS.iter().find(|c| c.id == id) {
            picked.push(check);
        }
    };
    // A WebSocket handshake gets only the websocket check (see probes_for).
    if rever_tools_probe::is_websocket_handshake(url) {
        push(&mut picked, "websocket");
        return picked;
    }
    push(&mut picked, "broken_auth");
    if has_id_param(url) {
        push(&mut picked, "idor");
    }
    // Path-only match here (the checklist has no body); probes_for also matches
    // the body so a body-only signal still gets the machine probe.
    if rever_tools_probe::is_race_sensitive(method, url, None) {
        push(&mut picked, "race");
    }
    if is_auth_endpoint(url) {
        push(&mut picked, "host_header");
    }
    if reflectable {
        for id in ["xss", "ssti", "cmdi", "sqli", "nosqli"] {
            push(&mut picked, id);
        }
    }
    if reflectable && (names.len() >= 2 || body_method) {
        push(&mut picked, "pathwrite");
    }
    if !names.is_empty() {
        push(&mut picked, "crlf");
    }
    if names
        .iter()
        .any(|name| rever_tools_probe::is_ssrf_param(name))
    {
        push(&mut picked, "ssrf");
    }
    if params.iter().any(|(name, value)| leads_on(name, value)) {
        push(&mut picked, "open_redirect");
    }
    if names.iter().any(|name| is_file_param(name))
        || path_names.iter().any(|seg| is_file_param(seg))
    {
        push(&mut picked, "lfi");
    }
    if rever_tools_probe::is_oauth_endpoint(url, None) {
        push(&mut picked, "oauth");
    }
    picked
}

/// The checks the scan runs on the machine for an endpoint: each is a tool that
/// takes a captured request and a parameter and answers yes or no.
pub(super) const MACHINE_CHECKS: [&str; 23] = [
    "access_control",
    "broken_auth",
    "idor",
    "xss",
    "ssti",
    "cmdi",
    "sqli",
    "nosqli",
    "crlf",
    // ssrf_probe is deterministic (in-band confirm from the app's own response,
    // active fetch loopback / lab gated), so the machine runs it, not a model.
    "ssrf",
    // cors_probe is deterministic (header evaluation + one confirm send), so the
    // machine runs it, not a model.
    "cors",
    // jwt_probe is deterministic and offline, so the machine runs it, not a model.
    "jwt",
    // graphql_probe is deterministic (offline schema read plus a few fixed small
    // reads), so the machine runs it, not a model.
    "graphql",
    // oauth_probe is deterministic (narrow endpoint match), so the machine runs it.
    "oauth",
    // race_probe is deterministic (narrow endpoint match), so the machine runs it.
    "race",
    // open_redirect_probe is deterministic (one raw replay per redirect param).
    "open_redirect",
    // host_header_probe is deterministic (narrow auth-endpoint match), machine-run.
    "host_header",
    // file_upload_probe is deterministic (offline type classification + a fixed,
    // capped set of bypass re-sends), so the machine runs it, not a model.
    "file_upload",
    // csrf_probe is deterministic (offline token/SameSite read plus one gated
    // confirm send), so the machine runs it, not a model.
    "csrf",
    // cache_poison_probe is deterministic (offline cache/reflection read plus a
    // bounded poison + clean pair), so the machine runs it, not a model.
    "cache_poison",
    // xxe_probe is deterministic (narrow XML-endpoint match, fixed in-band
    // payloads and a fixed response decision), so the machine runs it, not a model.
    "xxe",
    // websocket_probe is deterministic (offline handshake analysis + one gated
    // cross-origin upgrade), so the machine runs it, not a model.
    "websocket",
    // http_smuggling_probe is deterministic (offline proxy-signal read plus a
    // bounded timing-differential decision), so the machine runs it, not a model.
    "http_smuggling",
];

/// Whether an endpoint has a check that needs judgement (a file path, a URL or a
/// stored write): it gets a model probe whatever the machine probes said.
pub(super) fn needs_model_probe(method: &str, url: &str) -> bool {
    checks_for(method, url)
        .iter()
        .any(|check| !MACHINE_CHECKS.contains(&check.id))
}

pub fn checklist_for(method: &str, url: &str) -> String {
    render_checklist(checks_for(method, url))
}

/// The checklist cut down to the checks `keep` lets through: after the machine ran
/// its probes, a model probe is asked for the checks it could not run and for those
/// that fired.
pub(super) fn checklist_keeping(
    method: &str,
    url: &str,
    keep: impl Fn(&VulnCheck) -> bool,
) -> String {
    render_checklist(
        checks_for(method, url)
            .into_iter()
            .filter(|c| keep(c))
            .collect(),
    )
}

fn render_checklist(picked: Vec<&VulnCheck>) -> String {
    if picked.is_empty() {
        return String::new();
    }
    let lines: Vec<String> = picked
        .into_iter()
        .map(|check| {
            format!(
                "- [{}] {} 발견 시 finding_add(category:\"vuln\", severity:\"{}\", tags:[\"{}\"]).",
                check.owasp, check.check, check.severity, check.id
            )
        })
        .collect();
    format!(
        "적용 취약점 카테고리(해당되는 것만, 각 단발):\n{}",
        lines.join("\n")
    )
}

#[cfg(test)]
mod tests {
    use rever_tools_redteam::fix_hints::fix_hint;

    use super::*;

    #[test]
    fn every_check_has_a_fix_hint() {
        let missing: Vec<&str> = CHECKS
            .iter()
            .map(|check| check.id)
            .filter(|id| fix_hint(id).is_none())
            .collect();
        assert!(missing.is_empty(), "{missing:?}");
        assert_eq!(fix_hint("machine-probe"), None);
    }
}
