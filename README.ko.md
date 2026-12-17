<div align="center">

<img src="./docs/media/logo.png" alt="rever-browser" width="720" />

### 코딩 에이전트와 함께하는 웹 API 리버스 엔지니어링 브라우저

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Rust CI](https://github.com/greekr4/rever-browser/actions/workflows/rust-ci.yml/badge.svg)](./.github/workflows/rust-ci.yml)

[English](./README.md)

<img src="./docs/media/demo.gif" alt="채팅으로 시키면 에이전트가 실제 탭에서 Wikipedia를 검색하고 결과 페이지를 연 뒤 검색 API를 설명합니다. API Map과 Repeater에 그 요청이 보입니다" width="860" />

</div>

> **macOS 전용(Apple Silicon)입니다.** 2026년 11월 19일에 Electron 앱을 Rust(GPUI와 Servo)로 새로 만든 버전으로 바꿨습니다. 아래에서 서명된 앱을 받거나 소스에서 빌드하면 됩니다.

## 할 수 있는 일

Rust로 만든 데스크톱 브라우저입니다. [GPUI](https://github.com/zed-industries/gpui)로 만든 창 안에서 [Servo](https://servo.org) 엔진이 페이지를 그립니다. 사용자가 탭에서 사이트를 둘러보면 에이전트는 같은 탭에서 오간 요청을 분석합니다.

- **브라우저 하나를 같이 씁니다.** 에이전트가 하는 일을 실제 탭에서 그대로 볼 수 있습니다.
- **요청을 바로 기록합니다.** 엔진의 네트워크 계층에서 모든 요청과 WebSocket 메시지를 남깁니다.
- **API를 한눈에 봅니다.** 요청 목록을 보고 서로 비교할 수 있습니다. 사이트가 부른 엔드포인트는 API Map에 모입니다.
- **코드를 봅니다.** JavaScript 번들을 검색하고 난독화를 풉니다. 소스맵을 되살리고 WASM을 디컴파일합니다. Web Crypto를 후킹해서 키와 서명이 쓰이는 순간을 잡습니다.
- **요청을 다시 보내 봅니다.** 기록한 요청을 그 탭의 쿠키와 TLS 그대로 다시 보냅니다. 값을 바꿔 가며 따로 떼어 써도 되는 형태로 만듭니다.
- **자동화합니다.** 잘 되는 흐름을 매크로로 저장합니다. 요청 하나를 CLI 명령이나 Python 코드로 내보낼 수도 있습니다.
- **Red Team 모드.** 대상을 정하면 가입과 로그인을 하고 여러 페이지를 동시에 점검한 뒤 결과 보고서를 씁니다. 데이터를 바꾸는 요청은 내 컴퓨터와 직접 지정한 실습 대상에만 보냅니다.
- **프로필.** 프로필마다 쿠키를 따로 둡니다. Chrome 계열 브라우저와 Firefox와 Safari에서 로그인 상태를 가져올 수 있습니다.

## 설치 (macOS)

[v0.3.0 릴리스](https://github.com/greekr4/rever-browser/releases/tag/v0.3.0)에서 `rever-browser-0.3.0-arm64.dmg`를 받아 열고 앱을 Applications로 끌어다 놓으세요. Apple Silicon만 지원합니다.

Developer ID로 서명했지만 아직 공증(notarize)은 받지 않았습니다. 처음 실행할 때는 앱을 오른쪽 클릭해서 **열기**를 고르고 뜨는 창에서 다시 확인하세요. 그다음부터는 그냥 열립니다.

내장 에이전트를 쓰려면 PATH에 `claude`(Claude Code)가 있어야 합니다. JavaScript 난독화 해제를 쓰려면 `webcrack`도 설치하세요.

직접 빌드하고 싶으면 아래 빠른 시작을 보세요.

## Claude Code나 Codex에서 쓰기

```bash
"/Applications/Rever Browser.app/Contents/MacOS/revb" install
```

`~/.local/bin/revb`를 앱의 CLI에 연결하고 `rever` 스킬을 `~/.claude/skills`에 씁니다. Codex가 있으면 `~/.codex/skills`에도 씁니다. revb가 쓰지 않은 스킬 폴더는 스킬 폴더 옆의 `skills-backup/rever-<날짜>`로 옮겨 둡니다. Rever 안에서 사이트에 로그인한 뒤 에이전트에게 Rever를 쓰라고 하세요. 외부 에이전트는 페이지와 수집한 요청을 읽을 수만 있고 인증 헤더 값은 가려집니다. 클릭이나 재전송 같은 동작과 쿠키나 저장소 읽기는 지금은 거절됩니다. Rever 안의 에이전트는 키가 아니라 프로세스로 구분해 전체 권한을 그대로 씁니다. `revb uninstall`은 `revb install`이 쓴 것만 지웁니다.

## 빠른 시작

Claude Code나 셸을 쓸 수 있는 코딩 에이전트에 아래 내용을 붙여 넣으세요.

```text
Clone https://github.com/greekr4/rever-browser, run ./scripts/apply-rust-patches.sh,
then cargo build -p revb && cargo run -p rever -- https://example.com and tell me when the window is up.
```

직접 하려면 아래를 실행합니다. macOS와 stable Rust가 필요합니다.

```bash
git clone https://github.com/greekr4/rever-browser && cd rever-browser
./scripts/apply-rust-patches.sh   # 패치한 Servo 크레이트를 받습니다 (처음 한 번)
cargo build -p revb
cargo run -p rever -- <url>       # 첫 빌드는 Servo를 컴파일해서 오래 걸립니다
```

내장 에이전트를 쓰려면 PATH에 `claude`(Claude Code)가 있어야 합니다. JavaScript 난독화 해제를 쓰려면 `webcrack`도 설치하세요.

## 진행 상황

macOS 전용(Apple Silicon)입니다. 예전 Electron 앱은 git 기록에 남아 있습니다. 버그 제보와 PR은 언제든 받습니다. 자세한 내용은 [CONTRIBUTING.md](./CONTRIBUTING.md)를 보세요.

## 라이선스

[MIT](./LICENSE). 출처 표기는 [NOTICE](./NOTICE)에 있습니다. `patches/` 아래 Servo와 Stylo 패치는 MPL-2.0 파일을 고친 것이라 MIT가 아니라 MPL-2.0을 따릅니다. 배포 바이너리에 들어가는 서드파티 라이선스 목록은 [THIRD_PARTY_LICENSES.html](./THIRD_PARTY_LICENSES.html)에 있습니다.

## 사용할 때 주의할 점

rever-browser는 **허가받은** 보안 연구와 API 디버깅과 서비스 연동 작업에 쓰는 도구입니다. 직접 운영하거나 테스트 허락을 받은 시스템에만 쓰세요. 허락 없이 남의 API를 두드려 보면 이용 약관이나 법을 어길 수 있습니다. 사용에 대한 책임은 쓰는 사람에게 있습니다.
