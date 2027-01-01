<div align="center">

<img src="./docs/media/logo.png" alt="Rever Browser 로고" width="720" />

# Rever Browser

**Rust로 만든 에이전트 브라우저. Servo 엔진을 웹 API 리버싱에 맞게 다듬었습니다.**

사이트에 한 번 로그인하고 Rever를 켜 두세요.<br />
코딩 에이전트가 `revb`로 그 사이트를 다니며 페이지 뒤의 API 호출을 읽습니다.

<sub>[English](./README.md) · [简体中文](./README.zh-CN.md)</sub>

<br />

<img src="./docs/media/readme/hero.png" alt="필터 3개를 켠 에어비앤비 서울 검색 결과 아래에 Rever API Map이 POST /api/v3/StaysSearch 호출 3번을 보여 줍니다." width="1000" />

<sub>에어비앤비 검색 한 번에 호출이 107번 나갔고 그중 59번이 추적 엔드포인트 하나로 갔습니다. 숙소 목록은 StaysSearch에서 옵니다.</sub>

</div>

## What it does

Rever는 탭이 보내는 요청을 모두 기록하는 데스크톱 브라우저입니다. 스캔은 두 가지입니다.

- **API Scan**은 사이트를 클릭하고 입력하며 돌아다니고 그때 나가는 API 호출까지 모두 맵으로 정리합니다. 내 것이 아닌 사이트에서는 그 사이트로 보내는 POST나 DELETE처럼 데이터를 바꾸는 방식의 요청과 주소가 삭제나 로그아웃으로 읽히는 GET 요청을 기록만 하고 보내지 않습니다. 끝나면 리포트가 열리고 찾은 API는 CLI로 내보낼 수 있습니다.
- **Red Team**은 사이트의 보안 취약점을 점검하고 결과 보고서를 씁니다. 공격적인 탐침은 내 컴퓨터와 실습 호스트에만 보냅니다. 소유를 확인한 호스트에는 스캔을 시작할 때마다 먼저 묻고 허락한 때만 보냅니다. 발견 항목마다 코딩 에이전트에게 맡길 수리 작업을 복사하는 버튼이 있습니다.

API Map에는 사이트가 부른 엔드포인트가 모두 모입니다. Repeater에서는 요청을 고쳐 보내고 응답을 봅니다.

Rever 안의 에이전트 채팅은 Claude Code와 함께 Codex처럼 ACP(Agent Client Protocol)를 쓰는 에이전트를 돌립니다. Rever 밖의 코딩 에이전트는 앱에 들어 있는 CLI `revb`로 Rever를 움직입니다.

## Getting started

1. [최신 릴리스](https://github.com/greekr4/rever-browser/releases/latest)에서 dmg를 받아 열고 앱을 Applications로 끌어다 놓으세요.
2. Developer ID로 서명했지만 아직 공증을 받지 않아서 처음 실행은 macOS가 막습니다. 앱을 한 번 열고 **완료**를 누르세요. 그다음 **시스템 설정 > 개인정보 보호 및 보안**에서 Rever Browser에 관한 메시지 옆의 **그래도 열기**를 누르고 암호로 확인하세요.
3. CLI와 스킬을 설치합니다.

   ```bash
   "/Applications/Rever Browser.app/Contents/MacOS/revb" install
   ```

   `~/.local/bin/revb`를 앱의 CLI에 연결하고 `rever` 스킬을 `~/.claude/skills`에 씁니다. Codex가 있으면 `~/.codex/skills`에도 씁니다. revb가 쓰지 않은 스킬 폴더는 먼저 `skills-backup/rever-<날짜>`로 옮겨 둡니다. `revb uninstall`은 `revb install`이 쓴 것만 지웁니다.
4. Rever 안에서 필요한 사이트에 로그인하고 에이전트에게 Rever를 쓰라고 하세요.

Rever가 꺼져 있으면 `revb`가 켭니다. 새 릴리스가 나오면 `revb upgrade`를 직접 실행하세요. 스캔은 Claude Code 워커를 돌리므로 PATH에 `claude`가 있어야 합니다.

## Examples

### API Scan은 위키백과에서 무엇을 찾을까?

<a href="./docs/media/readme/api-scan.png"><img src="./docs/media/readme/api-scan.gif" alt="위키백과를 대상으로 한 Rever API Scan 화면입니다. 에이전트 5개가 페이지를 나란히 탐색하고 활동 로그와 페이지 수와 엔드포인트 수가 함께 보입니다." width="800" /></a>

에이전트 다섯 개가 위키백과를 돌아다니며 `GET /w/api.php`와 `GET /w/rest.php/v1/search/title`을 찾았고 문서 미리보기는 `GET /api/rest_v1/page/summary/<제목>`에서 왔습니다. 안전 펜스를 켜 두어서 데이터를 바꾸는 방식의 요청은 기록만 하고 보내지 않았습니다.

### 스캔이 끝나면 무엇이 남을까?

<img src="./docs/media/readme/report.png" alt="en.wikipedia.org API Scan 리포트입니다. 개요 숫자와 엔드포인트 7개의 API 맵이 보입니다." width="800" />

Rever가 HTML 리포트를 새 탭에 엽니다. 리포트는 읽기와 쓰기를 따로 세고 엔드포인트를 호스트와 경로별로 묶은 API 맵에 메서드와 상태를 함께 보여 줍니다.

### 찾은 API를 바로 불러 볼 수 있을까?

<img src="./docs/media/readme/export.png" alt="Rever 리포트의 CLI 내보내기 부분입니다. 위키백과 엔드포인트마다 만든 명령과 플래그가 보입니다." width="800" />

<img src="./docs/media/readme/export-run.png" alt="내보낸 위키백과 CLI를 터미널에서 보고 제목 검색 명령을 실행해 문서 3개를 받은 화면입니다." width="800" />

스캔 탭의 **CLI 내보내기**가 엔드포인트마다 명령을 하나씩 담은 `api.json`을 저장하고 앱 안의 실행 파일 `rever`가 실행합니다. 또는 AI 에이전트에게 `api.json`을 바탕으로 만들어 달라고 해도 됩니다. 같은 API를 OpenAPI 3.1 형식으로 적은 `openapi.json`도 함께 저장합니다.

```bash
alias rever='"/Applications/Rever Browser.app/Contents/MacOS/rever"'
rever api call api.json get-w-restphp-v1-search-title --q Rust --limit 3
```

스캔을 하지 않아도 됩니다. Chrome 네트워크 패널에서 HAR 파일을 저장하면 명령 하나로 같은 CLI를 만들 수 있습니다.

```bash
rever api export capture.har
```

`rever api check api.json`은 읽기 명령만 불러 보고 예전처럼 답하지 않는 명령을 알려 줍니다. `rever api diff <이전> <새것>`은 내보낸 결과 두 개에서 달라진 점을 보여 줍니다. `rever api diff openapi.json api.json`은 내보낸 호출 가운데 사이트의 OpenAPI 파일에 없는 것을 보여 줍니다.

### 구글 번역은 문장을 번역할 때 무엇을 보낼까?

<img src="./docs/media/readme/case-1.png" alt="구글 번역이 &quot;Where is the nearest subway station?&quot;을 한국어로 옮긴 화면 아래에 Rever API Map이 POST /_/TranslateWebserverUi/data/batchexecute를 보여 줍니다." width="800" />

`POST /_/TranslateWebserverUi/data/batchexecute?rpcids=MkEWBc`에 폼 필드 `f.req` 하나를 보내고 그 값은 문자열 안에 JSON 배열을 넣은 모양입니다. 응답은 `)]}'`로 시작하고 번역문은 중첩 배열 깊은 곳에 들어 있습니다.

### 위키백과 검색창은 글자를 칠 때 어떤 API를 부를까?

<img src="./docs/media/readme/case-2.png" alt="&quot;Rust programming&quot;을 입력한 위키백과 추천 목록 아래에 Rever API Map이 GET /w/rest.php/v1/search/title 호출 3번을 보여 줍니다." width="800" />

입력을 멈출 때마다 `GET /w/rest.php/v1/search/title?q=<입력값>&limit=10`을 부르고 여기서는 3번 불렀습니다. 응답 JSON의 `pages`에 추천 목록이 들어 있습니다.

### 트위치는 카테고리 페이지를 어떻게 불러올까?

<img src="./docs/media/readme/case-3.png" alt="트위치 Just Chatting 카테고리 화면 아래에 Rever API Map이 gql.twitch.tv의 POST /gql을 가장 많이 불린 엔드포인트로 보여 줍니다." width="800" />

거의 모든 데이터가 `POST https://gql.twitch.tv/gql` 한 곳으로 오가고 본문은 이름 붙은 작업 여러 개를 묶은 JSON 배열입니다. 작업마다 GraphQL 문장 대신 저장된 쿼리 해시를 보내고 채널 목록은 `DirectoryPage_Game`에서 옵니다.

## How it works

1. 터미널이나 Rever 채팅에서 코딩 에이전트에게 이 사이트의 검색이 어떤 API를 부르는지 묻습니다.
2. 에이전트가 `revb`로 자기 탭을 열고 사용자의 로그인 상태 그대로 사이트를 클릭하고 입력합니다.
3. Rever가 페이지가 보낸 요청을 모두 기록하고 엔드포인트를 API Map에 모읍니다.
4. 에이전트가 기능 뒤의 요청을 읽고 답하거나 클라이언트 코드를 씁니다.

## What agents can do through revb

- 페이지를 열고 클릭하고 입력하고 스크롤하기
- 페이지와 수집한 요청 읽기
- 쿠키와 웹 저장소 읽기
- 요청을 보내거나 수집한 요청을 다시 보내기

에이전트 여러 개가 동시에 일해도 됩니다. 에이전트가 연 탭에는 표시가 붙고 에이전트는 사용자의 탭을 닫거나 다른 에이전트의 탭을 움직이지 못합니다.

막아 둔 일과 사용자에게 맡기는 일도 있습니다.

- 에이전트가 고른 스크립트를 페이지에서 돌리거나 사이트를 탐침하면 거절되고 `revb`는 상태 코드 3으로 끝납니다.
- 로그인은 사용자가 합니다. 비밀번호와 일회용 코드와 카드 번호 칸은 에이전트의 입력을 받지 않습니다. 사람이 해야 하는 페이지가 나오면 에이전트가 탭을 넘기고 사용자가 마친 뒤 **계속**을 누릅니다.
- 파일 올리기와 한 사이트의 쿠키와 저장소 지우기는 매번 사용자가 Rever에서 **허용**을 눌러야 진행됩니다.

## Self-run benchmarks

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/media/readme/benchmarks-ko-dark.svg" />
  <img src="./docs/media/readme/benchmarks-ko-light.svg" alt="막대그래프 세 개입니다. 메모리 사용량은 브라우저 5개를 동시에 실행했을 때 Rever Browser 3.8GB이고 Chrome 5.7GB이고 Playwright MCP 6.6GB이고 Chrome DevTools MCP 7.8GB입니다. 시작 시간은 차례로 0.29초와 0.41초와 0.57초와 0.69초입니다. 토큰 사용량은 위키백과 작업 1건에 Rever Browser 약 24,000개이고 Playwright MCP 약 350,000개이고 Chrome DevTools MCP 약 400,000개입니다." width="560" />
</picture>

## Build from source

Rever가 켜져 있으면 먼저 종료하세요. 종료하지 않으면 켜져 있던 창이 주소를 대신 열고 새로 빌드한 앱은 켜지지 않습니다.

Claude Code나 셸을 쓸 수 있는 코딩 에이전트에 아래 내용을 붙여 넣으세요.

```text
Clone https://github.com/greekr4/rever-browser, run ./scripts/apply-rust-patches.sh,
then cargo build -p revb && cargo run -p rever -- https://example.com and tell me when the window is up.
```

직접 하려면 아래를 실행합니다. stable Rust가 필요합니다.

```bash
git clone https://github.com/greekr4/rever-browser && cd rever-browser
./scripts/apply-rust-patches.sh   # 패치한 Servo 크레이트를 받습니다 (처음 한 번)
cargo build -p revb
cargo run -p rever -- <url>       # 첫 빌드는 Servo를 컴파일해서 오래 걸립니다
```

`revb install`은 앱 번들 안에서만 동작합니다. 에이전트 설치는 릴리스 앱으로 하세요. 버그 제보와 PR 방법은 [CONTRIBUTING.md](./CONTRIBUTING.md)에 있습니다.

## Status

릴리스는 macOS(Apple Silicon)만 냅니다. Windows에서는 [소스에서 직접 빌드](#build-from-source)하세요.

## License

[MIT](./LICENSE). 출처 표기는 [NOTICE](./NOTICE)에 있습니다. `patches/` 아래 Servo와 Stylo 패치는 MPL-2.0 파일을 고친 것이라 MIT가 아니라 MPL-2.0을 따릅니다. 배포 바이너리에 들어가는 서드파티 라이선스 목록은 [THIRD_PARTY_LICENSES.html](./THIRD_PARTY_LICENSES.html)에 있습니다.

## Responsible use

rever-browser는 **허가받은** 보안 연구와 API 디버깅과 서비스 연동 작업에 쓰는 도구입니다. 직접 운영하거나 테스트 허락을 받은 시스템에만 쓰세요. 허락 없이 남의 API를 두드려 보면 이용 약관이나 법을 어길 수 있습니다. 사용에 대한 책임은 쓰는 사람에게 있습니다.
