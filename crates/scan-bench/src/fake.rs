//! Stands in for the model during a `--fake` run: answers every scan prompt at once, so
//! the whole pipeline runs with no tokens. It is written to the run's folder and named
//! in `REVER_CLAUDE_CLI`.

pub const FAKE_CLAUDE: &str = r#"#!/bin/sh
# scan-bench stand-in for the model: one canned answer per scan prompt.
while IFS= read -r line; do
  case "$line" in
    *'"type":"user"'*) ;;
    *) continue ;;
  esac
  reply=ok
  case "$line" in
    *AUTHED*'한 단어만'*) reply="PUBLIC" ;;
    *'scope_set('*) reply="[\\\"$SCAN_BENCH_ORIGIN/cart\\\"]" ;;
    *'finding_list · list_endpoints'*) reply="[]" ;;
    *'이 페이지다'*|*'여러 탭이 열려 있다'*|*'path_probe('*|*'에스컬레이션 단계'*|*'Red Team 단일 엔드포인트'*) reply="0" ;;
  esac
  printf '%s\n' "{\"type\":\"stream_event\",\"event\":{\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"$reply\"}}}"
  printf '%s\n' '{"type":"result","subtype":"success","stop_reason":"end_turn"}'
done
"#;

#[cfg(test)]
mod tests {
    use super::*;

    /// What the stand-in answers to one prompt line, the way the app writes it.
    fn answer(prompt: &str) -> String {
        use std::io::Write;
        use std::process::{Command, Stdio};
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("scan-bench-fake-{}-{serial}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let script = dir.join("fake-claude.sh");
        std::fs::write(&script, FAKE_CLAUDE).expect("write the stand-in");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
                .expect("make the stand-in runnable");
        }
        let line = serde_json::json!({
            "type": "user",
            "message": { "role": "user", "content": [{ "type": "text", "text": prompt }] }
        });
        let mut child = Command::new(&script)
            .env("SCAN_BENCH_ORIGIN", "http://127.0.0.1:8780")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start the stand-in");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(format!("{line}\n").as_bytes())
            .expect("send the prompt");
        let out = child.wait_with_output().expect("the stand-in's answer");
        let _ = std::fs::remove_dir_all(&dir);
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find_map(|message| {
                message["event"]["delta"]["text"]
                    .as_str()
                    .map(str::to_owned)
            })
            .unwrap_or_default()
    }

    #[test]
    fn auth_prompt_is_answered_public() {
        assert_eq!(
            answer("browser_navigate(\"http://x/\") 후 … 'AUTHED' 한 단어만"),
            "PUBLIC"
        );
    }

    #[test]
    fn discovery_gets_one_page_of_the_target() {
        assert_eq!(
            answer("scope_set({ hosts: [\"127.0.0.1\"] }) 로 범위를 고정하고"),
            r#"["http://127.0.0.1:8780/cart"]"#
        );
    }

    #[test]
    fn workers_report_no_findings() {
        assert_eq!(answer("여러 탭이 열려 있다. browser_tabs"), "0");
        assert_eq!(
            answer("탭 t3 이 이 페이지다(URL http://a.test/x). 그 탭만 다룬다."),
            "0"
        );
        assert_eq!(answer("Red Team 단일 엔드포인트 활성 프로브"), "0");
    }

    #[test]
    fn collect_gets_an_empty_list() {
        assert_eq!(
            answer("finding_list · list_endpoints · list_requests 로 모은다"),
            "[]"
        );
    }

    #[test]
    fn other_prompts_are_acknowledged() {
        assert_eq!(answer("scope_add({ hosts: [] }) 로"), "ok");
    }
}
