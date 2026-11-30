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

## 무엇을 하나

Rust로 만든 데스크톱 브라우저입니다. [GPUI](https://github.com/zed-industries/gpui) 셸이 [Servo](https://servo.org) 엔진을 감쌉니다. 대상 사이트를 실제 탭에서 브라우징하면, 에이전트가 지금 보고 있는 그 탭에서 발생한 트래픽을 다룹니다.

- **사용자와 에이전트가 브라우저 하나를 같이 씁니다.** 모든 단계를 실제 탭에서 봅니다.
- **실시간 캡처.** 엔진 네트워크 스택 안의 탭(tap)이 모든 요청과 WebSocket 프레임을 기록합니다.
- **트래픽을 읽습니다.** 요청을 나열하고 비교하며, 사이트가 호출한 모든 엔드포인트를 API Map으로 보여줍니다.
- **코드를 파고듭니다.** JavaScript 번들을 grep하고 난독화를 풀고, 소스맵을 복원하고, WASM을 디컴파일하고, Web Crypto를 후킹해 키와 서명이 쓰이는 순간 잡아냅니다.
- **재전송하고 변조합니다.** 캡처한 요청을 탭 자체의 쿠키와 TLS로 다시 보내고, 독립 실행될 때까지 변조합니다.
- **자동화합니다.** 동작하는 시퀀스를 매크로로 동결하거나, 요청을 CLI 명령이나 Python 클라이언트로 내보냅니다.
- **Red Team 모드.** 대상을 지정하면 계정을 만들어 로그인하고, 페이지들을 병렬로 스캔해 발견 리포트를 씁니다. 상태를 바꾸는 요청은 루프백과 직접 지정한 랩 대상 외에는 나가지 않도록 펜스가 막습니다.
- **프로필.** 격리된 쿠키 저장소를 쓰며, Chrome, Edge, Brave, Arc, Firefox, Safari에서 로그인 세션을 가져옵니다.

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

## 상태

개발 중입니다. macOS만, 소스 빌드만 지원하며 설치 파일은 아직 없습니다. 이 버전이 대체한 Electron 앱은 git 히스토리에 남아 있습니다. 버그 리포트와 PR을 환영합니다. [CONTRIBUTING.md](./CONTRIBUTING.md)를 보세요.

## 라이선스

[MIT](./LICENSE). 어트리뷰션은 [NOTICE](./NOTICE)를 보세요.

## 책임 있는 사용

rever-browser는 **인가된** 보안 연구와 API 디버깅, 상호운용성 작업을 위한 도구입니다. 소유했거나 테스트 허가를 받은 시스템에만 쓰세요. 인가받지 않은 API를 프로빙하는 것은 사이트 약관과 법을 위반할 수 있습니다. 사용 책임은 본인에게 있습니다.
