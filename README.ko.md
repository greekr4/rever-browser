<div align="center">

### 코딩 에이전트와 함께하는 웹 API 리버스 엔지니어링 브라우저

[English](./README.md)

<img src="./docs/media/demo.gif" alt="채팅으로 시키면 에이전트가 실제 탭에서 Wikipedia를 검색하고 결과 페이지를 연 뒤 검색 API를 설명합니다. API Map과 Repeater에 그 요청이 보입니다" width="860" />

</div>

> **macOS 전용(Apple Silicon)입니다.**

## 무엇인가요

Rever는 설치해 두고 로그인한 채로 계속 쓰는 데스크톱 브라우저입니다. Claude Code나 Codex 같은 코딩 에이전트는 앱 안에 들어 있는 명령줄 도구 `revb`로 Rever를 씁니다. 사이트 로그인은 사용자가 직접 합니다. 에이전트는 그 로그인 상태로 페이지를 다니고 페이지가 보낸 요청을 읽습니다.

Rever는 Rust로 만들었습니다. [GPUI](https://github.com/zed-industries/gpui)로 만든 창 안에서 [Servo](https://servo.org) 엔진이 페이지를 그립니다. 메모리를 적게 써서 탭 여러 개와 에이전트 여러 개를 동시에 돌릴 수 있도록 이 둘을 골랐습니다.

## 설치

1. [최신 릴리스](https://github.com/greekr4/rever-browser/releases/latest)에서 dmg를 받아 열고 앱을 Applications로 끌어다 놓으세요. 서명은 했지만 아직 공증(notarize)을 받지 않아서 처음 실행은 macOS가 막습니다. 시스템 설정의 개인정보 보호 및 보안에서 **그래도 열기**를 눌러 허용하세요.
2. CLI와 스킬을 설치합니다.

   ```bash
   "/Applications/Rever Browser.app/Contents/MacOS/revb" install
   ```

   `~/.local/bin/revb`를 앱의 CLI에 연결하고 `rever` 스킬을 `~/.claude/skills`에 씁니다. Codex가 있으면 `~/.codex/skills`에도 씁니다. revb가 쓰지 않은 스킬 폴더는 먼저 `skills-backup/rever-<날짜>`로 옮겨 둡니다. `revb uninstall`은 `revb install`이 쓴 것만 지웁니다.
3. 필요한 사이트에 Rever 안에서 로그인하세요. 그다음 에이전트에게 Rever를 쓰라고 하면 됩니다.

Rever가 꺼져 있으면 `revb`가 뒤에서 켭니다. 새 릴리스가 나오면 `revb upgrade`를 직접 실행하세요.

## 에이전트가 할 수 있는 일

Rever 밖의 에이전트가 할 수 있는 일입니다.

- 페이지를 열고 탭을 바꿉니다
- 클릭하고 입력합니다
- 스크롤하고 옵션을 고릅니다
- 페이지나 요소나 요청을 기다립니다
- 페이지와 Rever가 수집한 요청을 읽습니다. 인증 헤더와 토큰은 가려져 보입니다

할 수 없는 일입니다.

- 쿠키나 저장소 읽기
- 원하는 스크립트를 페이지에서 실행하기
- 요청을 보내거나 다시 보내기
- 사이트 탐침(probe)하기

거절된 호출은 거절됐다고 알려 주고 `revb`는 상태 코드 3으로 끝납니다.

파일 올리기와 사이트 하나의 쿠키와 저장소 지우기는 매번 사용자를 거칩니다. Rever의 그 탭에서 사용자가 허용을 눌러야 진행됩니다.

밖의 에이전트는 비밀번호나 일회용 코드나 카드 번호 칸에 입력할 수 없습니다. 로그인은 사용자가 할 일입니다.

## 탭을 사용자에게 넘기기

로그인이나 CAPTCHA처럼 사람이 해야 하는 단계가 나오면 에이전트가 그 탭을 사용자에게 넘깁니다. 탭에 뜨는 알림에 이유와 **계속**과 **중지** 버튼이 보입니다. 그 단계를 마치고 계속을 누르면 에이전트가 이어서 합니다. 중지를 누르면 그 사이트에서 에이전트의 작업이 끝납니다.

사용자가 탭을 잡고 있는 동안 에이전트는 그 탭을 읽지도 움직이지도 못합니다. 탭을 돌려받은 뒤에도 그동안 오간 요청의 내용은 볼 수 없습니다.

## 에이전트 여러 개를 함께

에이전트가 연 탭에는 그 에이전트의 탭이라는 표시가 붙습니다. 에이전트는 사용자의 탭을 닫을 수 없고 다른 에이전트가 쓰는 탭을 움직일 수도 없습니다. Rever는 `revb`를 실행한 프로세스로 에이전트를 구분하므로 따로 설정할 것이 없습니다.

## 앱 안의 기능

- **요청을 바로 기록합니다.** 엔진의 네트워크 계층에서 모든 요청과 WebSocket 메시지를 남깁니다.
- **API Map.** 사이트가 부른 엔드포인트가 한 지도에 모입니다. 요청 목록을 보고 서로 비교할 수 있습니다.
- **코드를 봅니다.** JavaScript 번들을 검색하고 난독화를 풉니다. 소스맵을 되살리고 WASM을 디컴파일합니다. Web Crypto를 후킹해서 키와 서명이 쓰이는 순간을 잡습니다.
- **요청을 다시 보내 봅니다.** 기록한 요청을 그 탭의 쿠키와 TLS 그대로 다시 보냅니다. 값을 바꿔 가며 따로 떼어 써도 되는 형태로 만듭니다.
- **자동화합니다.** 잘 되는 흐름을 매크로로 저장합니다. 요청 하나를 CLI 명령이나 Python 코드로 내보낼 수도 있습니다.
- **API Scan.** 사이트의 페이지를 돌며 페이지가 부르는 API를 보고서로 정리합니다.
- **Red Team 스캔.** 점검해도 되는 대상을 고르면 가입과 로그인을 하고 여러 페이지를 동시에 점검한 뒤 결과 보고서를 씁니다. 데이터를 바꾸는 요청은 내 컴퓨터와 실습 대상에만 보내고 그 밖에는 소유를 증명한 호스트에만 보냅니다.
- **프로필.** 프로필마다 쿠키를 따로 둡니다. Chrome과 다른 Chromium 계열 브라우저에서 로그인 상태를 가져올 수 있습니다.

스캔은 자기 에이전트 워커를 돌리므로 PATH에 `claude`(Claude Code)가 있어야 합니다. JavaScript 난독화 해제를 쓰려면 `webcrack`도 설치하세요.

## 소스에서 빌드하기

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

`revb install`은 앱 번들 안에서만 동작합니다. 위의 에이전트 설치는 릴리스 앱으로 하세요.

## 진행 상황

macOS 전용(Apple Silicon)입니다. 예전 Electron 앱은 git 기록에 남아 있습니다. 버그 제보와 PR은 언제든 받습니다. 자세한 내용은 [CONTRIBUTING.md](./CONTRIBUTING.md)를 보세요.

## 라이선스

[MIT](./LICENSE). 출처 표기는 [NOTICE](./NOTICE)에 있습니다. `patches/` 아래 Servo와 Stylo 패치는 MPL-2.0 파일을 고친 것이라 MIT가 아니라 MPL-2.0을 따릅니다. 배포 바이너리에 들어가는 서드파티 라이선스 목록은 [THIRD_PARTY_LICENSES.html](./THIRD_PARTY_LICENSES.html)에 있습니다.

## 사용할 때 주의할 점

rever-browser는 **허가받은** 보안 연구와 API 디버깅과 서비스 연동 작업에 쓰는 도구입니다. 직접 운영하거나 테스트 허락을 받은 시스템에만 쓰세요. 허락 없이 남의 API를 두드려 보면 이용 약관이나 법을 어길 수 있습니다. 사용에 대한 책임은 쓰는 사람에게 있습니다.
