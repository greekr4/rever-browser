<div align="center">

<img src="./docs/media/logo.png" alt="rever-browser" width="720" />

### 코딩 에이전트가 직접 모는, 웹 API 리버스 엔지니어링 브라우저.

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Rust CI](https://github.com/greekr4/rever-browser/actions/workflows/rust-ci.yml/badge.svg)](./.github/workflows/rust-ci.yml)

[English](./README.md)

<video src="https://github.com/greekr4/rever-browser/raw/50ee4386b48ca3fea8600ba6d95a1708ee5aafe2/docs/media/hero.mp4" controls muted autoplay loop playsinline width="860">
  <img src="./docs/media/hero.gif" alt="채팅 패널에서 물어보면 에이전트가 Perth 문서를 열고 실제 브라우저를 조종하며, API Map이 호출한 summary 요청을 보여주고 채팅이 그 응답을 설명한다" width="860" />
</video>

*채팅에 입력하면 에이전트가 페이지를 열고 실제 브라우저 탭을 직접 조종합니다. 채팅은 페이지의 summary API가 무엇을 돌려주는지 답하고, API Map은 그 요청을 보여줍니다. (영상이 재생되지 않으면 [GIF 폴백](./docs/media/hero.gif).)*

</div>

> **개발 중입니다.** 2026-11-19에 Electron 앱을 Rust(GPUI + Servo) 재작성 버전으로 바꿨습니다. 지금은 소스에서 빌드해야 하고 설치 파일은 아직 없습니다. macOS만 지원합니다.

## 빠른 시작

Claude Code(또는 셸을 쓰는 아무 코딩 에이전트)에 아래를 붙여 넣으세요.

```text
Clone https://github.com/greekr4/rever-browser, run ./scripts/apply-rust-patches.sh,
then cargo run -p rever -- https://example.com and tell me when the window is up.
```

직접 할 경우(macOS, stable Rust):

```bash
git clone https://github.com/greekr4/rever-browser && cd rever-browser
./scripts/apply-rust-patches.sh   # 벤더링된 Servo 크레이트를 받아 패치 (첫 실행)
cargo run -p rever -- <url>       # 첫 빌드는 Servo를 컴파일해서 오래 걸립니다
```

내장 에이전트를 쓰려면 PATH에 `claude`(Claude Code)가 있어야 합니다. `webcrack`은 선택이며 JavaScript 난독화 해제 툴을 켭니다.

## 무엇인가

Rust로 만든 데스크톱 브라우저입니다. [GPUI](https://github.com/zed-industries/gpui) 셸이 [Servo](https://servo.org) 엔진을 감쌉니다. 대상 사이트를 실제 탭에서 브라우징하면, 엔진 네트워크 스택 안의 탭(tap)이 모든 요청과 WebSocket 프레임을 기록합니다. 에이전트는 그 트래픽을 **178개 툴**로 다룹니다. 번들을 grep하고 난독화를 풀고, Web Crypto를 후킹하고, WASM을 디컴파일하고, 탭 자체의 쿠키와 TLS로 요청을 재전송하고, 페이지를 직접 조종합니다. 지금 보고 있는 그 탭에서 모든 단계가 펼쳐집니다.

에이전트는 이 툴들을 `revb`로 호출합니다. 의존성 없는 Node CLI가 유닉스 소켓으로 앱과 통신하므로, 어떤 에이전트든 또는 셸에서 직접 같은 툴 표면을 씁니다.

| 단계 | 에이전트가 하는 일 | 예시 툴 |
|---|---|---|
| **캡처** | 탭이 보낸 모든 요청을 읽음 | `list_requests`, `get_request`, `browser_navigate` |
| **분석** | 요청 뒤의 코드를 찾음 | `grep_scripts`, `crypto_trace_start`, `wasm_decompile` |
| **재현** | 브라우저 컨텍스트에서 재전송하고 변조함 | `repeater_send`, `intruder_run` |
| **자동화** | 동작하는 흐름을 매크로나 클라이언트로 동결함 | `create_macro`, `export_python_client` |

## 기능

**실시간 트래픽 캡처.** 탭이 보낸 모든 요청이 에이전트가 읽을 수 있는 실시간 목록에 쌓입니다. 거기서 거르고, 열고, 비교합니다. WebSocket 연결과 프레임도 캡처합니다.

<div align="center"><img src="./docs/media/traffic.gif" alt="위키백과를 브라우징하면 모든 요청이 Traffic 목록에 쌓이고, summary API로 걸러 하나를 연다" width="820" /></div>

**API Map.** 사이트가 호출한 모든 엔드포인트를 플로우나 트리로 그립니다. 메서드로 색을 입히고 호출 수로 굵기를 줍니다. 하나를 클릭하면 그 요청이 열립니다.

<div align="center"><img src="./docs/media/apimap.gif" alt="API Map이 페이지가 호출한 모든 엔드포인트를 플로우와 트리로 보여준다" width="820" /></div>

**Repeater.** 캡처한 요청을 고쳐서 탭 자체의 컨텍스트(쿠키, TLS, HTTP/2)로 재전송합니다. 독립 실행될 때까지 변조합니다.

<div align="center"><img src="./docs/media/repeater.gif" alt="캡처한 요청을 Repeater에서 고쳐 브라우저 자체 컨텍스트로 보낸다" width="820" /></div>

**Console.** 실시간 페이지에 JavaScript를 실행하고 결과를 바로 읽습니다.

<div align="center"><img src="./docs/media/console.gif" alt="Console 패널에서 실시간 페이지에 JavaScript를 실행한다" width="820" /></div>

**더 있습니다.**

- **번들과 스크립트, WASM 분석.** 캡처한 JavaScript를 다시 받지 않고 grep하고 추출하고 번들러를 판별하고 난독화를 풉니다. 소스맵으로 원본 TS나 JS를 복원하고, 안티봇 "VM" 번들을 표시하며, `.wasm`을 WAT나 C로 디컴파일합니다. 그래서 WebAssembly로 컴파일된 요청 서명이 더 이상 사각지대가 아닙니다.
- **크립토와 서명.** Web Crypto를 실시간 후킹해 키와 서명이 쓰이는 순간 잡아냅니다. HMAC와 해시를 계산하고, base64와 hex와 JWT 체인, protobuf와 gRPC-web 바디를 디코딩합니다.
- **Red Team 모드.** 대상 하나를 넣으면 임시 계정을 만들어 로그인하고, 사이트의 페이지들을 탭 그리드로 열어 병렬로 스캔하며 발견 리포트를 씁니다. 네트워크 펜스가 상태를 바꾸는 요청을 루프백과 직접 지정한 랩 대상에만 보내고, 그 밖에서는 합성 `204`로 응답하므로 자동 승인이 운영 서비스를 망가뜨리지 못합니다.
- **매크로와 워크플로.** 동작하는 툴 호출 시퀀스를 이름 붙인 매크로로 바꾸면 LLM 없이 결정적으로 재생됩니다. 캡처한 요청은 CLI 명령이나 Python 클라이언트로 내보냅니다.
- **프로필과 쿠키 가져오기.** 이름 붙인 영구 또는 시크릿 프로필이 각각 격리된 쿠키 저장소를 씁니다. Chrome, Edge, Brave, Arc, Chromium, Vivaldi, Firefox, Safari에서 로그인 세션을 가져옵니다.

## 동작 방식

하나의 Rust 워크스페이스입니다. `rever` 크레이트가 앱(Servo 탭을 호스팅하는 GPUI 창)이고, 각 관심사는 자기 크레이트(`rever-core`, `rever-control-server`, `rever-tools-*`, `rever-ui-*` 등)에 있습니다.

- **엔진 탭.** Servo를 패치(`patches/servo-net@0.8.0.patch`)와 함께 벤더링합니다. 모든 요청과 응답 바디, WebSocket 프레임이 인프로세스로 임베더에 흘러 `TrafficStore` 링 버퍼로 들어가고, 패널과 툴이 함께 읽습니다.
- **컨트롤 서버.** `rever-control-server`가 툴 레지스트리를 유닉스 소켓으로 제공합니다(경로와 토큰과 pid는 `control-endpoint.json`에 게시). 그래서 에이전트와 외부 클라이언트가 같은 툴을 씁니다.
- **에이전트 루프.** `claude` CLI가 stream-json으로 돌고, 모든 툴이 `revb` 셸 명령이라고 전달받습니다. 권한 요청은 위험한 툴을 지정하지 않은 `revb` 호출에만 자동 승인되고, 캡처는 하되 전송은 막는 펜스가 안전망입니다.

## 측정

에이전트 브라우저는 작업이 컨텍스트 윈도에 들어가야 쓸모가 있습니다. rever의 툴은 에이전트가 필요한 조각만 돌려줍니다(번들 전체 대신 grep 매치, 서명을 계산하는 코드 대신 캡처된 서명). 그래서 대상이 커져도 비용이 평평하게 유지됩니다.

<div align="center"><img src="./docs/media/token-savings.svg" alt="측정한 토큰 비용: Playwright MCP 대 rever-browser" width="820" /></div>

| 작업 (같은 에이전트 흐름으로 측정) | Playwright MCP | rever-browser | |
|---|--:|--:|:--|
| 서명된 요청 하나 재현 (shop demo) | 6,365 | 2,355 | **2.7배 적음** |
| 실제 422 KB 번들에서 서명 코드 찾기 | 178,244 | 819 | **218배 적음** |

Playwright MCP는 스크립트 바디 grep이나 크립토 후킹, Repeater가 없어서 JavaScript를 분석하려면 번들 전체를 컨텍스트에 넣어야 합니다. 실제 캡처 트래픽에 tiktoken(`cl100k`)으로 집계했습니다.

## Claude Code에서 쓰기 (`/rever` 스킬)

rever는 Claude Code 스킬을 제공해서 아무 `claude` 세션이 실행 중인 앱을 조종하고 툴을 쓰게 합니다. 스킬은 [greekr4/rever-browser-skill](https://github.com/greekr4/rever-browser-skill)에 있습니다.

```bash
npx skills add greekr4/rever-browser-skill --global --agent claude-code
```

앱을 실행하면(시작 시 컨트롤 소켓을 게시) 아무 `claude` 세션에서 `/rever`를 입력합니다. 지금은 macOS만 지원합니다.

## 상태

개발 중입니다. macOS만, 소스 빌드만 지원하며 설치 파일은 아직 없습니다. 이 버전이 대체한 Electron 앱은 git 히스토리에 남아 있습니다.

## 라이선스

[MIT](./LICENSE). 어트리뷰션은 [NOTICE](./NOTICE)를 보세요. 의존성 트리의 모든 패키지가 허용적 라이선스(MIT, Apache-2.0, ISC, BSD)를 씁니다. [webcrack](https://www.npmjs.com/package/webcrack)(MIT)은 번들하지 않고 별도 프로세스로 호출합니다.

## 책임 있는 사용

rever-browser는 **인가된** 보안 연구와 API 디버깅, 상호운용성 작업을 위한 도구입니다. 소유했거나 테스트 허가를 받은 시스템에만 쓰세요. 인가받지 않은 API를 재현하거나 변조하거나 프로빙하는 것은 사이트 약관과 법을 위반할 수 있습니다. 사용 책임은 본인에게 있습니다.

## 기여

버그 리포트와 기능 제안, PR을 환영합니다. [CONTRIBUTING.md](./CONTRIBUTING.md)를 보세요.
