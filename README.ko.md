<div align="center">

<img src="./docs/media/logo.png" alt="Rever Browser 로고" width="720" />

# Rever Browser

**Rust로 만든 에이전트 브라우저. Servo 엔진을 웹 API 리버싱에 맞게 다듬었습니다.**

사이트에 한 번 로그인하고 Rever를 켜 두세요.<br />
코딩 에이전트가 `revb`로 그 사이트를 다니며 페이지 뒤의 API 호출을 읽습니다.

<sub>[English](./README.md)</sub>

<br />

<img src="./docs/media/readme/hero.png" alt="필터 3개를 켠 에어비앤비 서울 검색 결과 아래에 Rever API Map이 POST /api/v3/StaysSearch 호출 3번을 보여 줍니다." width="1000" />

<sub>에어비앤비 검색 한 번에 호출이 107번 나갔고 그중 59번이 추적 엔드포인트 하나로 갔습니다. 숙소 목록은 StaysSearch에서 옵니다.</sub>

</div>

## What it does

Rever는 탭이 보내는 요청을 모두 기록하는 데스크톱 브라우저입니다. 스캔은 두 가지입니다.

- **API Scan**은 사이트를 클릭하고 입력하며 돌아다니고 그때 나가는 API 호출까지 모두 지도로 정리합니다. 내 것이 아닌 사이트에서는 데이터를 바꾸는 요청을 기록만 하고 보내지 않습니다. 끝나면 리포트가 열리고 찾은 API는 CLI로 내보낼 수 있습니다.
- **Red Team**은 사이트의 보안 취약점을 점검하고 결과 보고서를 씁니다. 공격적인 탐침은 내 컴퓨터와 실습 호스트에만 보냅니다. 소유를 확인한 호스트도 실습 호스트로 칩니다.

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

에이전트 다섯 개가 위키백과를 돌아다니며 `GET /w/api.php`와 `GET /w/rest.php/v1/search/title`을 찾았고 문서 미리보기는 `GET /api/rest_v1/page/summary/<제목>`에서 왔습니다. 안전 펜스를 켜 두어서 데이터를 바꾸는 요청은 기록만 하고 보내지 않았습니다.

### 스캔이 끝나면 무엇이 남을까?

<img src="./docs/media/readme/report.png" alt="en.wikipedia.org API Scan 리포트입니다. 개요 숫자와 엔드포인트 7개의 API 지도가 보입니다." width="800" />

Rever가 HTML 리포트를 새 탭에 엽니다. 리포트는 읽기와 쓰기를 따로 세고 엔드포인트를 호스트와 경로별로 묶은 API 지도에 메서드와 상태를 함께 보여 줍니다.

### 찾은 API를 바로 불러 볼 수 있을까?

<img src="./docs/media/readme/export.png" alt="Rever 리포트의 CLI 내보내기 부분입니다. 위키백과 엔드포인트마다 만든 명령과 플래그가 보입니다." width="800" />

<img src="./docs/media/readme/export-run.png" alt="내보낸 위키백과 CLI를 터미널에서 보고 제목 검색 명령을 실행해 문서 3개를 받은 화면입니다." width="800" />

Scan 패널의 **Export CLI**가 엔드포인트마다 명령을 하나씩 담은 `api.json`을 저장하고 앱 안의 실행 파일 `rever`가 실행합니다. 또는 AI 에이전트에게 `api.json`을 바탕으로 만들어 달라고 해도 됩니다.

```bash
rever api call api.json get-w-restphp-v1-search-title --q Rust --limit 3
```

### 구글 번역은 문장을 번역할 때 무엇을 보낼까?

<img src="./docs/media/readme/case-1.png" alt="구글 번역이 &quot;Where is the nearest subway station?&quot;을 한국어로 옮긴 화면 아래에 Rever API Map이 POST /_/TranslateWebserverUi/data/batchexecute를 보여 줍니다." width="800" />

`POST /_/TranslateWebserverUi/data/batchexecute?rpcids=MkEWBc`에 폼 필드 `f.req` 하나를 보내고 그 값은 문자열 안에 JSON 배열을 넣은 모양입니다. 응답은 `)]}'`로 시작하고 번역문은 중첩 배열 깊은 곳에 들어 있습니다.

### 위키백과 검색창은 글자를 칠 때 어떤 API를 부를까?

<img src="./docs/media/readme/case-2.png" alt="&quot;Rust programming&quot;을 입력한 위키백과 추천 목록 아래에 Rever API Map이 GET /w/rest.php/v1/search/title 호출 3번을 보여 줍니다." width="800" />

입력을 멈출 때마다 `GET /w/rest.php/v1/search/title?q=<입력값>&limit=10`을 부르고 여기서는 3번 불렀습니다. 응답 JSON의 `pages`에 추천 목록이 들어 있습니다.

### 트위치는 카테고리 페이지를 어떻게 불러올까?

<img src="./docs/media/readme/case-3.png" alt="트위치 Just Chatting 카테고리 화면 아래에 Rever API Map이 gql.twitch.tv의 POST /gql을 가장 많이 불린 엔드포인트로 보여 줍니다." width="800" />

거의 모든 데이터가 `POST https://gql.twitch.tv/gql` 한 곳으로 오가고 본문은 이름 붙은 작업 여러 개를 묶은 JSON 배열입니다. 작업마다 GraphQL 문장 대신 저장된 쿼리 해시를 보내고 채널 목록은 `DirectoryPage_Game`에서 옵니다.

## Benchmarks

M2 Pro와 메모리 16GB가 들어간 맥 미니에서 Rever 0.3.6을 헤드리스 Chrome과 헤드리스 Chrome을 움직이는 MCP 서버 두 개와 함께 쟀습니다.

### 브라우저를 여러 개 띄우면 메모리를 얼마나 쓸까?

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/media/readme/bench-memory-dark.svg" />
  <img src="./docs/media/readme/bench-memory-light.svg" alt="사용 중인 메모리 막대그래프입니다. 브라우저 5개에서 Rever는 3.8GB이고 Chrome은 5.7GB이고 Playwright MCP는 6.6GB이고 Chrome DevTools MCP는 7.8GB입니다. 10개에서는 차례로 7.6GB와 9.0GB와 11.8GB와 11.5GB입니다. 20개에서는 11.8GB와 11.6GB와 14.9GB와 15.1GB이고 두 MCP 서버는 끝나기 전에 멈췄습니다." width="560" />
</picture>

Rever 5개는 3.8GB를 썼고 Chrome 5개는 5.7GB를 썼고 Playwright MCP 브라우저 5개는 6.6GB를 썼습니다. Rever 브라우저 하나는 프로세스 하나이고 Chrome은 여섯에서 여덟 개입니다. Chrome과의 차이는 10개에서 줄고 20개에서는 없어집니다. Chrome의 메모리는 압축도 더 잘 되어서 RAM과 스왑에서 차지한 크기로는 5개일 때만 Rever가 Chrome보다 적게 씁니다. 두 MCP 서버는 20개에서 스왑이 2GB 늘어나서 도중에 멈췄습니다.

### 새 브라우저가 뜨는 데 얼마나 걸릴까?

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/media/readme/bench-start-dark.svg" />
  <img src="./docs/media/readme/bench-start-light.svg" alt="새 브라우저가 로컬 페이지를 열 때까지 걸린 시간의 막대그래프입니다. Rever는 0.29초이고 Chrome은 0.41초이고 Playwright MCP는 0.57초이고 Chrome DevTools MCP는 0.69초입니다." width="560" />
</picture>

Rever를 켜고 0.29초 뒤면 로컬 페이지가 열려 있습니다.

### 에이전트는 글을 얼마나 읽어야 할까?

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./docs/media/readme/bench-text-dark.svg" />
  <img src="./docs/media/readme/bench-text-light.svg" alt="작업 하나에 에이전트가 읽는 글의 양을 그린 막대그래프입니다. Rever는 93KB이고 Playwright MCP는 1,257KB이고 Chrome DevTools MCP는 1,232KB입니다." width="560" />
</picture>

`revb`는 기본값으로 화면에 보이는 것의 개요만 돌려주고 긴 글은 80자쯤에서 자릅니다. 그렇게 작업 하나에 에이전트가 읽는 글이 93KB입니다. MCP 서버들은 페이지 전체를 글까지 모두 돌려주어서 1,200KB를 넘습니다.

브라우저가 5개나 10개일 때는 거의 모든 단계에서 아직 Chrome이 빠릅니다. 4분 동안 Chrome 10개는 이 작업을 333번 끝냈고 Rever 10개는 205번 끝냈습니다. 20개에서는 둘 다 240번쯤 끝냈습니다.

<details>
<summary>어떻게 쟀을까?</summary>

- 2026년 12월 23일에 Rever 0.3.6과 Chrome for Testing 159와 Playwright MCP 0.0.88과 Chrome DevTools MCP 1.17.0으로 쟀습니다.
- 브라우저마다 스크립트가 하나씩 붙어 영어 위키백과에서 같은 작업을 4분 동안 되풀이했습니다. 대문을 열고 검색하고 첫 결과를 열고 다섯 번 스크롤하고 페이지를 읽고 요청 목록을 봅니다. 그다음 문서 세 개를 더 열어 읽고 두 번 뒤로 갑니다. AI 모델은 쓰지 않았습니다.
- 메모리는 시작하기 전보다 맥 전체가 더 쓴 양이고 압축된 메모리는 원래 크기로 셉니다. 2분에서 4분 사이의 중앙값을 두 번 재서 평균을 냈고 0.5GB쯤 틀릴 수 있습니다. 10개와 20개의 작업 횟수는 한 번 잰 값입니다.
- RAM과 스왑에서 차지한 크기로 세면 5개에서는 Rever가 가장 적고(4.0GB이고 Chrome은 5.7GB) 10개에서는 가장 많습니다(7.7GB이고 Chrome은 6.7GB). 20개에서도 Chrome보다 많습니다(8.0GB이고 Chrome은 7.3GB). 이 값은 1GB 넘게 틀릴 수 있어서 10개와 20개의 순서는 확실하지 않습니다.
- 스왑이 2GB 늘어나면 멈췄습니다. 20개를 띄운 두 MCP 서버가 두 번 다 여기에 걸렸고 이 숫자는 멈출 때까지의 값입니다. Chrome DevTools MCP의 20개 메모리는 한 번 잰 값입니다. 맥은 쉬는 상태가 아니어서 첫 측정 전에 이미 스왑을 3GB쯤 쓰고 있었습니다.
- 시작 시간은 새 프로필로 켠 값이고 프로그램 파일은 이미 디스크 캐시에 있었습니다. MCP 서버의 시간에는 서버를 켜는 시간도 들어 있습니다.
- Chrome은 헤드리스로 돌렸습니다. Rever는 평소처럼 창을 띄우고 보조 라이브러리로 보이지 않게 했습니다.
- 작업 하나에 쓴 CPU는 Rever가 Chrome의 2.4배(5개)와 2.6배(10개)와 1.3배(20개)였습니다.
- 다섯 번 스크롤한 뒤 `revb`가 돌려준 답은 거의 비어 있었습니다(460바이트). 그때 페이지 전체를 읽었다면 작업 하나에 338KB쯤입니다. 페이지 전체를 읽어도 긴 글은 잘립니다. 위키백과 Rust 문서가 246KB이고 Playwright MCP는 500KB입니다. Playwright MCP는 페이지를 파일로도 저장해서 에이전트가 파일의 일부만 읽으면 글이 더 적게 듭니다. Chrome DevTools MCP는 클릭할 때도 페이지를 함께 돌려주게 했는데 이것은 기본값이 아닙니다.
- Rever 0.3.6은 브라우저 20개를 오래 돌리면 꺼질 수 있습니다. 이번에는 한 번도 꺼지지 않았지만 앞선 시험에서는 한 시간에 한 번에서 세 번 꺼졌습니다.

</details>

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

## Build from source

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
