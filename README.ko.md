<div align="center">

<img src="./docs/media/logo.png" alt="Rever Browser 로고" width="720" />

# Rever Browser

**Rust로 만든 에이전트 브라우저. Servo 엔진을 웹 API 리버싱에 맞게 다듬었습니다.**

사이트에 한 번 로그인하고 Rever를 켜 두세요.<br />
코딩 에이전트가 `revb`로 그 사이트를 다니며 페이지 뒤의 API 호출을 읽습니다.

<sub>[English](./README.md)</sub>

<br />

<img src="./docs/media/readme/case-1.png" alt="crates.io에서 serde를 검색한 Rever 화면입니다. API Map에 GET /api/v1/crates가 보이고 채팅 입력창에 질문이 있습니다." width="1000" />

<sub>Rever에서 crates.io를 검색한 화면. API Map에 검색창 뒤의 호출이 보입니다.</sub>

</div>

## 하는 일

Rever는 탭이 보내는 모든 요청을 기록하는 데스크톱 브라우저입니다. Claude Code나 Codex 같은 코딩 에이전트는 앱 안에 들어 있는 CLI `revb`로 Rever를 움직입니다. 에이전트는 사용자의 로그인 상태로 일하고 직접 본 요청을 근거로 답합니다.

같은 일을 앱에서 직접 할 수도 있습니다. API Map에는 사이트가 부른 엔드포인트가 모두 모이고 Repeater는 요청을 따로 떼어 써도 될 때까지 다시 보내 봅니다. API Scan은 사이트의 API를 보고서로 정리합니다. Red Team 스캔은 페이지의 취약점을 점검하고 데이터를 바꾸는 요청은 내 컴퓨터와 실습 대상 또는 소유를 증명한 호스트에만 보냅니다.

## 시작하기

1. [최신 릴리스](https://github.com/greekr4/rever-browser/releases/latest)에서 dmg를 받아 열고 앱을 Applications로 끌어다 놓으세요.
2. Developer ID로 서명했지만 아직 공증(notarize)을 받지 않아서 처음 실행은 macOS가 막습니다. 앱을 한 번 열고 **완료**를 누르세요. 그다음 **시스템 설정 > 개인정보 보호 및 보안**에서 Rever Browser에 관한 메시지 옆의 **그래도 열기**를 누르고 암호로 확인하세요.
3. CLI와 스킬을 설치합니다.

   ```bash
   "/Applications/Rever Browser.app/Contents/MacOS/revb" install
   ```

   `~/.local/bin/revb`를 앱의 CLI에 연결하고 `rever` 스킬을 `~/.claude/skills`에 씁니다. Codex가 있으면 `~/.codex/skills`에도 씁니다. revb가 쓰지 않은 스킬 폴더는 먼저 `skills-backup/rever-<날짜>`로 옮겨 둡니다. `revb uninstall`은 `revb install`이 쓴 것만 지웁니다.
4. 필요한 사이트에 Rever 안에서 로그인하세요. 그다음 에이전트에게 Rever를 쓰라고 하면 됩니다.

Rever가 꺼져 있으면 `revb`가 켭니다. 새 릴리스가 나오면 `revb upgrade`를 직접 실행하세요. 스캔은 Claude Code 워커를 돌리므로 PATH에 `claude`가 있어야 합니다.

## 사례

사례마다 에이전트에게 던진 질문 하나에서 시작합니다.

### crates.io 검색창은 어떤 API를 부를까?

<img src="./docs/media/readme/case-1.png" alt="crates.io에서 serde를 검색한 Rever 화면입니다. API Map에 GET /api/v1/crates가 보이고 채팅 입력창에 질문이 있습니다." width="800" />

검색창은 `q=serde`를 붙여 `GET /api/v1/crates`를 부르고 `crates` 목록과 `meta` 객체가 담긴 JSON을 받습니다. `meta.total`은 결과 수이고 `meta.next_page`는 다음 페이지 쿼리입니다.

### DEV 홈 피드는 스크롤할 때 다음 글을 어떻게 불러올까?

<img src="./docs/media/readme/case-2.png" alt="스크롤한 DEV 홈 피드 화면입니다. Rever API Map이 GET /search/feed_content 호출 4번을 보여 줍니다." width="800" />

피드 바닥에 가까워지면 페이지가 `page`를 하나 올려 `GET /search/feed_content`를 다시 부릅니다. 응답 JSON의 `result`에 다음 글 15개가 들어 있습니다.

### HN Search에서 기간 필터를 Past Week로 바꾸면 요청의 무엇이 바뀔까?

<img src="./docs/media/readme/case-3.png" alt="지난 주 rust 검색 결과를 연 Rever 화면입니다. API Map에 Algolia 검색 엔드포인트로 간 POST 호출 2번이 보입니다." width="800" />

검색은 모두 Algolia의 `/1/indexes/Item_dev/query`로 가는 `POST` 요청이고 본문은 JSON입니다. Past Week를 고르면 `numericFilters`에 7일 전 시각의 `created_at_i>` 조건만 더해지고 나머지 본문은 그대로입니다.

## 작동 방식

1. **질문합니다.** 코딩 에이전트에게 사이트에 대해 묻습니다. 예를 들어 검색이 어떤 API를 부르는지 묻습니다.
2. **에이전트가 revb로 Rever를 움직입니다.** 사용자의 로그인 상태로 자기 탭에서 사이트를 열고 사람처럼 클릭하고 입력하고 스크롤합니다.
3. **Rever가 요청을 기록합니다.** 페이지가 보낸 요청이 모두 남고 그 엔드포인트가 API Map에 모입니다.
4. **에이전트가 근거를 읽습니다.** 기능 뒤의 요청을 읽고 답하거나 그 요청으로 클라이언트 코드를 씁니다.

## revb로 에이전트가 할 수 있는 일

Rever 밖의 에이전트가 할 수 있는 일입니다.

- 페이지를 열고 클릭하고 입력하고 스크롤하기
- 페이지와 수집한 요청 읽기
- 쿠키와 웹 저장소 읽기
- 요청을 보내거나 수집한 요청을 다시 보내기

에이전트 여러 개가 동시에 일할 수 있습니다. 에이전트가 연 탭에는 그 에이전트의 탭이라는 표시가 붙습니다. 어떤 에이전트도 사용자의 탭을 닫거나 다른 에이전트의 탭을 움직일 수 없습니다.

안전을 위해 막아 두거나 사용자에게 남겨 둔 일도 있습니다.

- 에이전트가 고른 스크립트를 페이지에서 실행하는 일과 사이트를 탐침(probe)하는 일은 거절됩니다. 이때 `revb`는 상태 코드 3으로 끝납니다.
- 로그인은 사용자가 합니다. 비밀번호와 일회용 코드와 카드 번호 칸은 에이전트의 입력을 받지 않습니다. 사람이 해야 하는 페이지가 나오면 에이전트가 탭을 넘기고 사용자가 마친 뒤 **계속**을 누릅니다.
- 파일 올리기와 사이트 하나의 쿠키와 저장소 지우기는 매번 Rever에서 사용자가 **허용**을 눌러야 진행됩니다.

## 소스에서 빌드하기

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

`revb install`은 앱 번들 안에서만 동작합니다. 에이전트 설치는 릴리스 앱으로 하세요. 버그 제보와 PR은 언제든 받습니다. 자세한 내용은 [CONTRIBUTING.md](./CONTRIBUTING.md)를 보세요.

## 진행 상황

릴리스는 macOS(Apple Silicon)만 냅니다. Windows에서는 [소스에서 직접 빌드](#소스에서-빌드하기)하세요.

## 라이선스

[MIT](./LICENSE). 출처 표기는 [NOTICE](./NOTICE)에 있습니다. `patches/` 아래 Servo와 Stylo 패치는 MPL-2.0 파일을 고친 것이라 MIT가 아니라 MPL-2.0을 따릅니다. 배포 바이너리에 들어가는 서드파티 라이선스 목록은 [THIRD_PARTY_LICENSES.html](./THIRD_PARTY_LICENSES.html)에 있습니다.

## 사용할 때 주의할 점

rever-browser는 **허가받은** 보안 연구와 API 디버깅과 서비스 연동 작업에 쓰는 도구입니다. 직접 운영하거나 테스트 허락을 받은 시스템에만 쓰세요. 허락 없이 남의 API를 두드려 보면 이용 약관이나 법을 어길 수 있습니다. 사용에 대한 책임은 쓰는 사람에게 있습니다.
