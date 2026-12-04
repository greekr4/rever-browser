# Release notes template

Paste into the GitHub release body and fill in the per-version lines.

## v0.3.1

- Burp 계열 도구 추가: 대량 전송(Intruder), Sequencer, Collaborator(로컬 전용), Match & Replace, Comparer, Decoder
- 하단 패널 프레임워크: 명령 팔레트와 그룹 칩 바, "+ 더보기" 메뉴
- CanvasKit WebGL2 텍스트 렌더링 수정과 캔버스 성능 개선
- Servo 기능 스위치(servo-prefs) 활성화
- 한국어 IME 입력 수정: contenteditable 입력과 preedit 오버레이
- 도구 이름을 영어로 정리
- Servo MPL 라이선스 고지 추가
- 컴팩트 할당자를 기본값으로 전환

Licenses: rever-browser is MIT. The Servo engine and Stylo are MPL-2.0; our patches to them are under `patches/` and stay MPL-2.0. The Servo source and our patches are at https://github.com/greekr4/rever-browser. Third-party licenses for the shipped binary are in `THIRD_PARTY_LICENSES.html`, also carried inside the .app.
