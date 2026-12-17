use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;

use rever_control::socket::{self, Reply};
use serde_json::{Value, json};
use tempfile::TempDir;

const SECRET: &str = "test-control-secret";

fn run(dir: &TempDir, args: &[&str], input: &str, success: bool) -> (String, String) {
    run_env(dir, args, input, success, &[("REVER_NO_LAUNCH", "1")])
}

/// Every run points REVER_APP at a missing bundle so no test can start an app.
fn run_env(
    dir: &TempDir,
    args: &[&str],
    input: &str,
    success: bool,
    env: &[(&str, &str)],
) -> (String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_revb"))
        .env("HOME", dir.path())
        .env("REVER_USER_DATA_DIR", dir.path())
        .env("REVER_SHOT_DIR", dir.path())
        .env("REVER_APP", dir.path().join("Missing Rever.app"))
        .env_remove("REVER_NO_LAUNCH")
        .env_remove("REVER_LAUNCH_TIMEOUT")
        .envs(env.iter().copied())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let out = String::from_utf8(output.stdout).unwrap();
    let err = String::from_utf8(output.stderr).unwrap();
    assert!(!out.contains(SECRET) && !err.contains(SECRET));
    assert_eq!(output.status.success(), success, "{args:?}: {out} {err}");
    (out, err)
}

fn fixture() -> (TempDir, socket::ControlServer) {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let path = dir.path().join("control.sock");
    let endpoint = json!({"socket": path, "token": SECRET, "version": env!("CARGO_PKG_VERSION"), "pid": std::process::id()});
    std::fs::write(
        dir.path().join("control-endpoint.json"),
        endpoint.to_string(),
    )
    .unwrap();
    let server = socket::serve(&path, SECRET, Arc::new(|call| {
        let args = call.args;
        let text = match call.tool.as_str() {
            "__catalog" => return Reply::result(json!({"version": env!("CARGO_PKG_VERSION"), "tools":[
                {"name":"echo", "description":"Echo arguments. More.", "inputSchema":{"properties":{"tab":{"type":"integer"}}}}
            ]})),
            "echo" | "browser_evaluate" => args.to_string(),
            "browser_navigate" => "ok".into(),
            "plain" => "{ not json".into(),
            "number" => "3".into(),
            "bad_image" => return Reply::result(json!({"content":[
                {"type":"text","text":"data:image/png;base64,A"},
                {"type":"text","text":"already clicked"}
            ]})),
            "browser_snapshot" if args["markdown"] == true => "before\n--- page markdown ---\n# 제목\n".into(),
            "image" => return Reply::result(json!({"content":[
                {"type":"text","text":"data:image/png;base64,YWJj"},
                {"type":"text","text":"saved"},
                {"type":"text","text":format!("note {SECRET}")}
            ]})),
            "long" => "[1,\n\n[truncated: showing 3 of 5 chars. Call tool_result_more with resultId=\"res_1\", offset=3 for the rest.]".into(),
            "expired" => "abc\n\n[truncated: showing 3 of 5 chars. Call tool_result_more with resultId=\"gone\", offset=3 for the rest.]".into(),
            "tool_result_more" if args == json!({"resultId":"res_1","offset":3,"limit":60000}) => "2]\n\n[end of result: 5 chars total]".into(),
            "tool_result_more" => return Reply::error(format!("expired {SECRET}")),
            "fail" => return Reply::result(json!({"isError":true, "content":[{"type":"text","text":"refused"}]})),
            _ => return Reply::error("unexpected call"),
        };
        Reply::result(json!({"content":[{"type":"text","text":text}]}))
    })).unwrap();
    (dir, server)
}

#[test]
fn guide_is_embedded_and_works_offline() {
    let dir = tempfile::tempdir().unwrap();
    let guide = run(&dir, &["skill"], "", true).0;
    assert!(guide.contains(env!("CARGO_PKG_VERSION")));
    assert!(guide.ends_with("<!-- END revb skill -->\n"));
    assert!(run(&dir, &["list"], "", false).1.contains("Start the app"));
}

#[test]
fn cold_call_names_the_missing_app_and_the_opt_out_fails_fast() {
    let dir = tempfile::tempdir().unwrap();
    let err = run_env(&dir, &["list"], "", false, &[]).1;
    assert!(
        err.contains("Missing Rever.app") && err.contains("REVER_APP"),
        "{err}"
    );
    let err = run_env(&dir, &["--no-launch", "list"], "", false, &[]).1;
    assert!(err.contains("Start the app"), "{err}");
    let err = run_env(&dir, &["list"], "", false, &[("REVER_NO_LAUNCH", "1")]).1;
    assert!(err.contains("Start the app"), "{err}");
}

#[test]
fn help_describes_auto_start_and_skill_never_launches() {
    let dir = tempfile::tempdir().unwrap();
    let help = run_env(&dir, &["--help"], "", true, &[]).0;
    for word in [
        "--no-launch",
        "REVER_NO_LAUNCH",
        "REVER_APP",
        "REVER_LAUNCH_TIMEOUT",
    ] {
        assert!(help.contains(word), "{word}");
    }
    let err = run_env(&dir, &["skill", "--full"], "", true, &[]).1;
    assert!(!err.contains("Missing Rever.app"), "{err}");
}

#[test]
fn full_guide_finishes_even_when_the_catalog_is_offline() {
    let dir = tempfile::tempdir().unwrap();
    let (guide, err) = run(&dir, &["skill", "--full"], "", true);
    assert!(guide.contains(env!("CARGO_PKG_VERSION")));
    assert!(guide.ends_with("<!-- END revb skill -->\n"));
    assert!(err.contains("live tool list unavailable"));
}

#[test]
fn malformed_image_warns_without_losing_the_tool_result() {
    let (dir, _server) = fixture();
    let (out, err) = run(&dir, &["call", "bad_image"], "", true);
    assert_eq!(out, "already clicked\n");
    assert!(err.contains("invalid base64"));
    assert!(!err.contains("image saved"));
}

#[test]
fn failed_step_prints_completed_results_and_redacts_secrets() {
    let (dir, _server) = fixture();
    let steps = json!([
        {"tool":"echo","args":{"clicked":true,"note":SECRET}},
        {"tool":"number"},
        {"tool":"fail"},
        {"tool":"unexpected"}
    ]);
    let (out, err) = run(&dir, &["run", "-"], &steps.to_string(), false);
    assert_eq!(
        serde_json::from_str::<Value>(&out).unwrap(),
        json!([{"clicked":true,"note":"[redacted]"},3])
    );
    assert!(err.contains("step 3 (fail): refused"));
}

#[test]
fn exposes_only_public_endpoint_fields_and_lists_the_catalog() {
    let (dir, _server) = fixture();
    let ep = run(&dir, &["endpoint"], "", true).0;
    assert_eq!(
        serde_json::from_str::<Value>(&ep).unwrap(),
        json!({"socket":dir.path().join("control.sock"), "pid":std::process::id(), "version":env!("CARGO_PKG_VERSION")})
    );
    for name in ["list", "--list"] {
        assert_eq!(run(&dir, &[name], "", true).0, "echo\tEcho arguments.\n");
    }
    let guide = run(&dir, &["skill", "--full"], "", true).0;
    assert!(guide.contains("`echo`") && guide.ends_with("<!-- END revb skill -->\n"));
    let tool = run(&dir, &["describe", "echo"], "", true).0;
    assert!(tool.contains("inputSchema"));
    assert_eq!(
        run(&dir, &["call", "echo", "--tab=2"], "", true).0,
        "{\n  \"tab\": 2\n}\n"
    );
}

#[test]
fn handles_pages_images_and_errors() {
    let (dir, _server) = fixture();
    assert_eq!(
        run(&dir, &["call", "long"], "", true).0,
        "[\n  1,\n  2\n]\n"
    );
    assert!(
        run(&dir, &["call", "expired"], "", false)
            .1
            .contains("expired")
    );
    assert!(
        run(&dir, &["call", "fail"], "", false)
            .1
            .contains("refused")
    );
    let (out, err) = run(&dir, &["call", "image"], "", true);
    assert_eq!(out, "saved\n");
    let path = err
        .lines()
        .next()
        .unwrap()
        .split_once("image saved ")
        .unwrap()
        .1;
    assert_eq!(std::fs::read(path).unwrap(), b"abc");
    assert!(err.contains("note"));
}

#[test]
fn accepts_files_and_stdin_and_stops_on_failure() {
    let (dir, _server) = fixture();
    let steps = r#"[{"tool":"echo"},{"tool":"echo","args":{"x":1}}]"#;
    let file = dir.path().join("steps.json");
    std::fs::write(&file, steps).unwrap();
    for arg in ["-", file.to_str().unwrap()] {
        let out = run(
            &dir,
            &["run", arg],
            if arg == "-" { steps } else { "" },
            true,
        )
        .0;
        assert_eq!(
            serde_json::from_str::<Value>(&out).unwrap(),
            json!([{},{"x":1}])
        );
    }
    assert!(
        run(
            &dir,
            &["run"],
            r#"[{"tool":"fail"},{"tool":"unexpected"}]"#,
            false
        )
        .1
        .contains("refused")
    );
    assert!(
        !run(
            &dir,
            &["run"],
            r#"[{"tool":"fail"},{"tool":"echo","args":42}]"#,
            false
        )
        .1
        .contains("refused")
    );
    assert_eq!(run(&dir, &["md", "about:blank"], "", true).0, "# 제목\n");
    let out = run(&dir, &["eval", "-"], "2 + 2", true).0;
    assert_eq!(
        serde_json::from_str::<Value>(&out).unwrap(),
        json!({"expression":"2 + 2"})
    );
}

#[test]
fn preserves_text_and_formats_json_scalars() {
    let (dir, _server) = fixture();
    assert_eq!(run(&dir, &["call", "plain"], "", true).0, "{ not json\n");
    assert_eq!(run(&dir, &["call", "number"], "", true).0, "3\n");
    let (out, _) = run(&dir, &["call", "echo", r#"{"x":true}"#], "", true);
    assert_eq!(out, "{\n  \"x\": true\n}\n");
}

#[test]
fn malformed_endpoint_and_version_diagnostics_do_not_echo_secrets() {
    let (dir, _server) = fixture();
    let file = dir.path().join("control-endpoint.json");
    let mut ep: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    ep["version"] = json!(format!("99.0.{SECRET}"));
    std::fs::write(&file, ep.to_string()).unwrap();
    assert!(run(&dir, &["list"], "", true).1.contains("warning"));
    ep["pid"] = json!(SECRET);
    std::fs::write(&file, ep.to_string()).unwrap();
    assert!(run(&dir, &["endpoint"], "", false).1.contains("invalid"));
}
