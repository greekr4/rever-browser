use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use rever_control::socket::{self, Access, Reply};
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
    let (code, out, err) = run_code(dir, args, input, env);
    assert_eq!(code == 0, success, "{args:?}: {out} {err}");
    (out, err)
}

/// Exit status, stdout and stderr; no secret may show in either stream.
fn run_code(
    dir: &TempDir,
    args: &[&str],
    input: &str,
    env: &[(&str, &str)],
) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_revb"))
        .env("HOME", dir.path())
        .env("REVER_USER_DATA_DIR", dir.path())
        .env("REVER_SHOT_DIR", dir.path())
        .env("REVER_APP", dir.path().join("Missing Rever.app"))
        .env_remove("REVER_NO_LAUNCH")
        .env_remove("REVER_LAUNCH_TIMEOUT")
        // No test reaches GitHub; the notice tests turn the check back on.
        .env("REVER_NO_UPDATE_CHECK", "1")
        .env("REVER_RELEASE_URL", "file:///nonexistent/release.json")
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
    (output.status.code().unwrap_or(-1), out, err)
}

/// A folder with a short path, for the path of a Unix socket.
fn short_dir() -> TempDir {
    #[cfg(unix)]
    return tempfile::tempdir_in("/tmp").unwrap();
    #[cfg(windows)]
    return tempfile::tempdir().unwrap();
}

/// A process that only runs.
fn other_process() -> Child {
    #[cfg(unix)]
    return Command::new("/bin/sleep").arg("60").spawn().unwrap();
    #[cfg(windows)]
    return Command::new("ping")
        .args(["-n", "60", "127.0.0.1"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
}

/// What the app says of itself in its data folder.
fn write_endpoint(dir: &TempDir, server: &socket::ControlServer, pid: u32) {
    let endpoint = json!({"socket": server.path(), "token": SECRET, "version": env!("CARGO_PKG_VERSION"), "pid": pid});
    std::fs::write(
        dir.path().join("control-endpoint.json"),
        endpoint.to_string(),
    )
    .unwrap();
}

/// A server that trusts nobody: revb is an outside caller.
fn fixture() -> (TempDir, socket::ControlServer) {
    fixture_trusting(None)
}

/// `trusted_root` plays the app: this test process, whose child revb is.
fn fixture_trusting(trusted_root: Option<u32>) -> (TempDir, socket::ControlServer) {
    let dir = short_dir();
    let path = dir.path().join("control.sock");
    let server = socket::serve(&path, SECRET, trusted_root, Arc::new(|call, access, _: &socket::Client| {
        let args = call.args;
        let text = match call.tool.as_str() {
            // Real tool names meet the server's own rule for an outside caller.
            name @ ("cookie_list" | "local_storage_get" | "session_storage_get"
            | "replay_request" | "repeater_send" | "auth_dump" | "console_eval"
            | "sqli_probe" | "cookie_delete" | "local_storage_clear")
                if access == Access::ReadOnly
                    && !rever_tool_profile::external_access::external_may_call(name) =>
            {
                return Reply::refused(
                    "approval_required",
                    rever_tool_profile::external_access::refusal_message(name),
                );
            }
            "cookie_list" => "cookies".into(),
            name @ ("local_storage_get" | "session_storage_get" | "replay_request"
            | "repeater_send" | "auth_dump" | "console_eval" | "sqli_probe"
            | "cookie_delete" | "local_storage_clear") => format!("{name} ran"),
            "__catalog" if args["tool"] == "browser_type" => return Reply::result(json!({"tools":[
                {"name":"browser_type", "inputSchema":{"properties":{"whole":{"type":"boolean"}}}}
            ]})),
            "__catalog" => return Reply::result(json!({"version": env!("CARGO_PKG_VERSION"), "tools":[
                {"name":"echo", "description":"Echo arguments. More.", "inputSchema":{"properties":{"tab":{"type":"integer"}}}}
            ]})),
            "echo" | "browser_evaluate" | "browser_type" => args.to_string(),
            "browser_navigate" => "ok".into(),
            "plain" => "{ not json".into(),
            "number" => "3".into(),
            "version" => "1.10".into(),
            "order" => "{\"order\": 123456789012345678901, \"price\": 12.50}".into(),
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
            "popup_click" => return Reply::result(json!({"content":[
                {"type":"text","text":"clicked r4"},
                {"type":"text","text":"[popup] tab t5 opened https://pop.test/"},
                {"type":"text","text":"[dialog] alert: hi"}
            ]})),
            "popup_json" => return Reply::result(json!({"content":[
                {"type":"text","text":"{\"ok\":true}"},
                {"type":"text","text":"[popup] tab t5 opened https://pop.test/"}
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
    write_endpoint(&dir, &server, std::process::id());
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

/// An agent reads the output of its tools to the end, and Rever outlives the revb that started it.
#[cfg(windows)]
#[test]
fn a_started_app_does_not_keep_the_output_of_revb_open() {
    let dir = short_dir();
    let source = dir.path().join("app.rs");
    let code = "fn main() { std::thread::sleep(std::time::Duration::from_secs(40)) }";
    std::fs::write(&source, code).unwrap();
    // Not in `dir`, which is deleted while the app still runs.
    let app = std::env::temp_dir().join(format!("revb-test-app-{}.exe", std::process::id()));
    let mut rustc = Command::new("rustc");
    let built = rustc.arg(&source).arg("-o").arg(&app).status();
    assert!(built.unwrap().success());
    let began = std::time::Instant::now();
    let env = [
        ("REVER_APP", app.to_str().unwrap()),
        ("REVER_LAUNCH_TIMEOUT", "2"),
    ];
    let (_, err) = run_env(&dir, &["list"], "", false, &env);
    assert!(err.contains("was not ready after 2s"), "{err}");
    assert!(began.elapsed().as_secs() < 20, "{:?}", began.elapsed());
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
fn version_prints_and_touches_no_file() {
    let releases = tempfile::tempdir().unwrap();
    let newer = release_fixture(releases.path(), "v99.0.0", None);
    let on = [
        ("REVER_NO_UPDATE_CHECK", ""),
        ("REVER_RELEASE_URL", newer.as_str()),
    ];
    for words in [&["--version"][..], &["--no-launch", "--version"]] {
        let dir = tempfile::tempdir().unwrap();
        let (out, err) = run_env(&dir, words, "", true, &on);
        let version = concat!("revb ", env!("CARGO_PKG_VERSION"), "\n");
        assert_eq!((out.as_str(), err.as_str()), (version, ""));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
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
        json!([{"clicked":true,"note":"[redacted]"},"3"])
    );
    assert!(err.contains("step 3 (fail): refused"));
}

#[test]
fn exposes_only_public_endpoint_fields_and_lists_the_catalog() {
    let (dir, server) = fixture();
    let ep = run(&dir, &["endpoint"], "", true).0;
    assert_eq!(
        serde_json::from_str::<Value>(&ep).unwrap(),
        json!({"socket":server.path(), "pid":std::process::id(), "version":env!("CARGO_PKG_VERSION")})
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
        "{\"tab\":2}\n"
    );
    // The app judges a line by the last of two equal keys, so revb has to take it too.
    assert_eq!(
        run(&dir, &["call", "echo", r#"{"tab":1,"tab":2}"#], "", true).0,
        "{\"tab\":2}\n"
    );
}

#[test]
fn prints_what_the_tool_said_letter_for_letter() {
    let (dir, _server) = fixture();
    let order = "{\"order\": 123456789012345678901, \"price\": 12.50}";
    for (tool, said) in [("version", "1.10"), ("order", order), ("number", "3")] {
        assert_eq!(run(&dir, &["call", tool], "", true).0, format!("{said}\n"));
        let steps = json!([{"tool":"echo"},{"tool":tool}]).to_string();
        let last = run(&dir, &["run", "--last", "-"], &steps, true).0;
        assert_eq!(last, format!("{said}\n"));
    }
    let steps = json!([{"tool":"version"},{"tool":"order"}]).to_string();
    let all = run(&dir, &["run", "-"], &steps, true).0;
    assert_eq!(all, format!("[\n\"1.10\",\n{order}\n]\n"));
}

#[test]
fn handles_pages_images_and_errors() {
    let (dir, _server) = fixture();
    assert_eq!(run(&dir, &["call", "long"], "", true).0, "[1,2]\n");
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
    assert_eq!(out, "saved\n\nnote [redacted]\n");
    let path = err
        .lines()
        .next()
        .unwrap()
        .split_once("image saved ")
        .unwrap()
        .1;
    assert_eq!(std::fs::read(path).unwrap(), b"abc");
    assert!(!err.contains("note"), "{err}");
}

#[test]
fn a_popup_note_reaches_stdout_after_the_result() {
    let (dir, _server) = fixture();
    let (out, err) = run(&dir, &["call", "popup_click"], "", true);
    assert_eq!(
        out,
        "clicked r4\n\n[popup] tab t5 opened https://pop.test/\n[dialog] alert: hi\n"
    );
    assert!(!err.contains("[popup]"), "{err}");
    // A JSON result keeps parsing: the notes go inside it.
    let (out, _) = run(&dir, &["call", "popup_json"], "", true);
    assert_eq!(
        serde_json::from_str::<Value>(&out).unwrap(),
        json!({"ok": true, "notes": ["[popup] tab t5 opened https://pop.test/"]})
    );
    let steps = json!([{"tool":"popup_json"}]).to_string();
    let (out, _) = run(&dir, &["run", "-"], &steps, true);
    assert_eq!(
        serde_json::from_str::<Value>(&out).unwrap(),
        json!([{"ok": true, "notes": ["[popup] tab t5 opened https://pop.test/"]}])
    );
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

/// A running app that is not above revb, so revb takes itself for an outside agent. It
/// opens t5 for it and answers `browser_snapshot` with `page`.
struct OutsideApp {
    dir: TempDir,
    _server: socket::ControlServer,
    /// Stands in for the app's process.
    process: std::process::Child,
    calls: Arc<std::sync::Mutex<Vec<(String, Value)>>>,
}

impl Drop for OutsideApp {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl OutsideApp {
    fn new(page: Value) -> Self {
        let dir = short_dir();
        let path = dir.path().join("control.sock");
        let process = other_process();
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = calls.clone();
        let answer = move |call: socket::Call, _: Access, _: &socket::Client| {
            let args = call.args;
            log.lock().unwrap().push((call.tool.clone(), args.clone()));
            let text = |text: String| json!({"content":[{"type":"text","text":text}]});
            let refused = |tool: &str| {
                Reply::refused(
                    "approval_required",
                    rever_tool_profile::external_access::refusal_message(tool),
                )
            };
            Reply::result(match (call.tool.as_str(), args["action"].as_str()) {
                ("__catalog", _) if args["tool"] == "auth_dump" => return refused("auth_dump"),
                ("__catalog", _) => json!({"version": "0", "closed": 104, "tools": [
                    {"name":"echo","description":"Echo.","inputSchema":{"properties":{"tab":{}}}}
                ]}),
                ("browser_tabs", Some("open")) if args["url"] == "https://seventh.test/" => {
                    json!({"isError":true,"content":[{"type":"text","text":"You already have 6 tabs open."}]})
                }
                ("browser_tabs", Some("open")) => text(format!(
                    "opened background tab t5: {}\n0 * t1 user https://mail.test/ Mail\n1   t5 agent",
                    args["url"].as_str().unwrap()
                )),
                ("browser_tabs", Some("close")) => text("closed tab t5".to_owned()),
                ("browser_wait_for", _) => text(json!({"ready":true}).to_string()),
                ("browser_snapshot", _) => page.clone(),
                _ => return Reply::error("unexpected call"),
            })
        };
        let _server = socket::serve(&path, SECRET, None, Arc::new(answer)).unwrap();
        write_endpoint(&dir, &_server, process.id());
        Self {
            dir,
            _server,
            process,
            calls,
        }
    }

    /// `revb md <url>`: exit status, stdout, stderr and the calls it made.
    fn md(&self, url: &str) -> (i32, String, String, Vec<(String, Value)>) {
        self.calls.lock().unwrap().clear();
        let env = [("REVER_NO_LAUNCH", "1")];
        let (code, out, err) = run_code(&self.dir, &["md", url], "", &env);
        (code, out, err, self.calls.lock().unwrap().clone())
    }
}

fn page_with(title: &str, markdown: &str) -> Value {
    json!({"content":[{"type":"text","text": format!(
        "url: https://example.com/home\ntitle: {title}\n\n- text\n\n--- page markdown ---\n{markdown}\n"
    )}]})
}

fn closed_t5() -> (String, Value) {
    (
        "browser_tabs".to_owned(),
        json!({"action":"close","tab":"t5"}),
    )
}

#[test]
fn md_reads_an_own_tab_and_closes_it() {
    let mut page = page_with("Example Domain", "# Example\n\nText");
    let note = json!({"type":"text","text":"[popup] tab t6 opened https://pop.test/ (by the page in tab t5)"});
    page["content"].as_array_mut().unwrap().push(note);
    let app = OutsideApp::new(page);
    let (code, out, err, calls) = app.md("https://example.com");
    assert_eq!(code, 0, "{out} {err}");
    assert!(
        out.starts_with(
            "# Example\n\nText\n\n[popup] the page opened a window (https://pop.test/)."
        ),
        "{out}"
    );
    assert!(
        err.contains("url: https://example.com/home\n") && err.contains("title: Example Domain\n"),
        "{err}"
    );
    let open = json!({"action":"open","url":"https://example.com"});
    assert_eq!(calls.first(), Some(&("browser_tabs".to_owned(), open)));
    // The window its page opened goes with it.
    let close = |tab: &str| json!({"action":"close","tab":tab});
    let closed: Vec<&Value> = calls
        .iter()
        .map(|(_, args)| args)
        .filter(|a| a["action"] == "close")
        .collect();
    assert!(
        closed.contains(&&close("t5")) && closed.contains(&&close("t6")),
        "{closed:?}"
    );
    // Every other call names the new tab: one without it works on the user's.
    assert!(calls.len() > 3, "{calls:?}");
    for (tool, args) in calls[1..]
        .iter()
        .filter(|(_, args)| args["action"] != "close")
    {
        assert_eq!(args["tab"], "t5", "{tool} {args}");
        assert_ne!(tool, "browser_navigate");
    }
}

#[test]
fn md_fails_when_the_page_does_not_load() {
    let app = OutsideApp::new(page_with(
        "Error loading page",
        "Could not load the requested page: ConnectionFailure",
    ));
    let (code, out, err, calls) = app.md("https://down.test/");
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(
        err.contains("https://down.test/ did not load: Could not load the requested page"),
        "{err}"
    );
    assert_eq!(calls.last(), Some(&closed_t5()));
}

#[test]
fn md_closes_its_tab_after_an_error() {
    let app = OutsideApp::new(
        json!({"isError":true,"content":[{"type":"text","text":"the page does not answer"}]}),
    );
    let (code, out, err, calls) = app.md("https://example.com");
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(err.contains("revb: the page does not answer"), "{err}");
    assert_eq!(calls.last(), Some(&closed_t5()));
}

#[test]
fn md_gives_the_apps_answer_on_when_it_gets_no_tab() {
    let app = OutsideApp::new(page_with("", ""));
    let (code, out, err, calls) = app.md("https://seventh.test/");
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert_eq!(err, "revb: You already have 6 tabs open.\n");
    assert_eq!(calls.len(), 1, "no other tab is read instead: {calls:?}");
}

#[test]
fn the_outside_catalog_counts_closed_tools_and_describe_says_one_is_closed() {
    let app = OutsideApp::new(Value::Null);
    let env = [("REVER_NO_LAUNCH", "1")];
    let (_, out, _) = run_code(&app.dir, &["list"], "", &env);
    assert!(
        out.starts_with("echo\tEcho.\n104 more tools are closed to agents outside Rever."),
        "{out}"
    );
    // The same for its flags, which need the schema.
    for args in [
        &["describe", "auth_dump"][..],
        &["call", "auth_dump", "--origin", "x"],
    ] {
        let (code, out, err) = run_code(&app.dir, args, "", &env);
        assert_eq!((code, out.as_str()), (3, ""), "{err}");
        assert!(
            err.contains("auth_dump is not open to outside agents."),
            "{err}"
        );
    }
    let (code, _, err) = run_code(&app.dir, &["describe", "nope"], "", &env);
    assert_eq!(code, 1);
    assert!(err.contains("no tool named nope. Run revb list"), "{err}");
}

#[test]
fn broken_json_says_how_to_write_the_object() {
    let (dir, _server) = fixture();
    for args in [
        // What is left of '{"tab": 2}' without the single quotes.
        &["{tab:", "2}"][..],
        &["{tab:2}"],
        &["[1]"],
        &["2"],
    ] {
        let args = [&["call", "echo"][..], args].concat();
        let (out, err) = run(&dir, &args, "", false);
        assert_eq!(out, "", "{args:?}");
        for part in [
            "must be one JSON object",
            r#"browser_click '{"ref":"r12"}'"#,
            "the shell",
            "revb describe echo",
        ] {
            assert!(err.contains(part), "{args:?}: {err}");
        }
    }
}

#[test]
fn preserves_text_and_formats_json_scalars() {
    let (dir, _server) = fixture();
    assert_eq!(run(&dir, &["call", "plain"], "", true).0, "{ not json\n");
    assert_eq!(run(&dir, &["call", "number"], "", true).0, "3\n");
    let (out, _) = run(&dir, &["call", "echo", r#"{"x":true}"#], "", true);
    assert_eq!(out, "{\"x\":true}\n");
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

#[test]
fn a_refused_call_exits_with_status_3() {
    let (dir, _server) = fixture();
    let (code, out, err) = run_code(
        &dir,
        &["call", "console_eval", "{}"],
        "",
        &[("REVER_NO_LAUNCH", "1")],
    );
    assert_eq!(code, 3, "{out} {err}");
    assert!(err.contains("console_eval is not open to outside agents. Do it in Rever yourself, or ask the agent inside Rever. (error code: approval_required)"), "{err}");
}

/// Script, probes, profile-wide clears and the auth header dump stay closed to an
/// outside agent.
#[test]
fn still_closed_tools_exit_with_status_3() {
    let (dir, _server) = fixture();
    for tool in [
        "console_eval",
        "sqli_probe",
        "cookie_delete",
        "local_storage_clear",
        "auth_dump",
    ] {
        let (code, out, err) =
            run_code(&dir, &["call", tool, "{}"], "", &[("REVER_NO_LAUNCH", "1")]);
        assert_eq!(code, 3, "{tool}: {out} {err}");
        assert!(
            err.contains(&format!("{tool} is not open to outside agents")),
            "{err}"
        );
    }
}

/// The owner opened cookie and storage reads and replay and repeater to outside
/// agents on 2026-12-21.
#[test]
fn an_outside_agent_reads_cookies_and_storage_and_replays_requests() {
    let (dir, _server) = fixture();
    let env = [("REVER_NO_LAUNCH", "1")];
    let (code, out, err) = run_code(&dir, &["call", "cookie_list"], "", &env);
    assert_eq!((code, out.as_str()), (0, "cookies\n"), "{err}");
    for tool in [
        "local_storage_get",
        "session_storage_get",
        "replay_request",
        "repeater_send",
    ] {
        let (code, out, err) = run_code(&dir, &["call", tool, "{}"], "", &env);
        assert_eq!((code, out), (0, format!("{tool} ran\n")), "{err}");
    }
}

#[test]
fn a_refused_call_inside_a_step_file_stops_the_run_with_status_3() {
    let (dir, _server) = fixture();
    let steps = json!([
        {"tool":"number"},
        {"tool":"console_eval"},
        {"tool":"echo"}
    ]);
    let (code, out, err) = run_code(
        &dir,
        &["run", "-"],
        &steps.to_string(),
        &[("REVER_NO_LAUNCH", "1")],
    );
    assert_eq!(code, 3, "{out} {err}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap(), json!(["3"]));
    assert!(
        err.contains("step 2 (console_eval): console_eval is not open to outside agents"),
        "{err}"
    );
}

#[test]
fn a_revb_the_app_started_runs_writes() {
    let (dir, _server) = fixture_trusting(Some(std::process::id()));
    let env = [("REVER_NO_LAUNCH", "1")];
    let (code, out, err) = run_code(&dir, &["call", "console_eval"], "", &env);
    assert_eq!((code, out.as_str()), (0, "console_eval ran\n"), "{err}");
    let steps = json!([{"tool":"console_eval"}]).to_string();
    let (code, out, _) = run_code(&dir, &["run", "-"], &steps, &env);
    assert_eq!(
        (code, serde_json::from_str::<Value>(&out).unwrap()),
        (0, json!(["console_eval ran"]))
    );
}

/// A copy of this revb inside a fake app bundle, as `revb install` expects.
#[cfg(unix)]
fn bundled_revb(root: &std::path::Path) -> std::path::PathBuf {
    let exe = root.join("Rever Test.app/Contents/MacOS/revb");
    std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_revb"), &exe).unwrap();
    exe.canonicalize().unwrap()
}

/// Runs `exe` with a temporary HOME and a PATH without ~/.local/bin.
#[cfg(unix)]
fn setup_run(
    exe: &std::path::Path,
    home: &std::path::Path,
    args: &[&str],
) -> (i32, String, String) {
    let output = Command::new(exe)
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .env("REVER_USER_DATA_DIR", home.join("data"))
        .env("REVER_APP", home.join("Missing Rever.app"))
        .env_remove("REVER_NO_LAUNCH")
        .env("REVER_NO_UPDATE_CHECK", "1")
        .env("REVER_RELEASE_URL", "file:///nonexistent/release.json")
        .args(args)
        .output()
        .unwrap();
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    (
        output.status.code().unwrap_or(-1),
        text(output.stdout),
        text(output.stderr),
    )
}

#[cfg(unix)]
#[test]
fn install_links_revb_writes_skills_and_keeps_an_old_skill_as_a_backup() {
    let root = short_dir();
    let exe = bundled_revb(root.path());
    let home = root.path().join("home");
    let old = home.join(".claude/skills/rever");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::write(old.join("SKILL.md"), "old MCP skill").unwrap();
    std::fs::write(old.join("helper.py"), "print(1)").unwrap();
    let old_codex = home.join(".codex/skills/rever");
    std::fs::create_dir_all(&old_codex).unwrap();
    std::fs::write(old_codex.join("SKILL.md"), "old codex skill").unwrap();

    let (code, out, err) = setup_run(&exe, &home, &["install", "--dry-run"]);
    assert_eq!(code, 0, "{out} {err}");
    assert!(
        out.contains("would link") && out.contains("would move"),
        "{out}"
    );
    assert!(
        !home.join(".local/bin/revb").exists(),
        "a dry run changes nothing"
    );
    assert_eq!(
        std::fs::read_to_string(old.join("SKILL.md")).unwrap(),
        "old MCP skill"
    );

    let (code, out, err) = setup_run(&exe, &home, &["install"]);
    assert_eq!(code, 0, "{out} {err}");
    assert_eq!(
        std::fs::read_link(home.join(".local/bin/revb")).unwrap(),
        exe
    );
    assert!(
        out.contains("export PATH=\"$HOME/.local/bin:$PATH\""),
        "{out}"
    );
    assert!(
        !home.join("data").exists(),
        "install never starts or looks for the app"
    );
    // Backups sit outside the skills folders, so neither agent loads them.
    let backup_of = |agent: &str| {
        let folder = home.join(agent).join("skills-backup");
        let names: Vec<_> = std::fs::read_dir(&folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(names[0].starts_with("rever-"), "{names:?}");
        folder.join(&names[0])
    };
    let backup = backup_of(".claude");
    assert_eq!(
        std::fs::read_to_string(backup_of(".codex").join("SKILL.md")).unwrap(),
        "old codex skill"
    );
    assert_eq!(
        std::fs::read_to_string(backup.join("helper.py")).unwrap(),
        "print(1)"
    );
    for skill in [
        old.join("SKILL.md"),
        home.join(".codex/skills/rever/SKILL.md"),
    ] {
        let text = std::fs::read_to_string(&skill).unwrap();
        assert!(
            text.contains("written by revb install") && text.contains("revb skill"),
            "{text}"
        );
    }
    assert!(!old.join("helper.py").exists());

    // Running it again keeps our own skill in place and makes no second backup.
    assert_eq!(setup_run(&exe, &home, &["install"]).0, 0);
    let count = std::fs::read_dir(home.join(".claude/skills"))
        .unwrap()
        .count();
    assert_eq!(count, 1, "only rever; the backup is elsewhere");
    backup_of(".claude");

    let (code, out, err) = setup_run(&exe, &home, &["uninstall"]);
    assert_eq!(code, 0, "{out} {err}");
    assert!(home.join(".local/bin/revb").symlink_metadata().is_err());
    assert!(!old.exists() && !home.join(".codex/skills/rever").exists());
    assert!(
        backup.join("helper.py").exists(),
        "uninstall leaves the backup alone"
    );
    assert!(home.join(".codex").is_dir());
}

#[cfg(unix)]
#[test]
fn install_stops_before_a_revb_it_did_not_write() {
    let root = short_dir();
    let exe = bundled_revb(root.path());
    let home = root.path().join("home");
    std::fs::create_dir_all(home.join(".local/bin")).unwrap();
    std::fs::write(home.join(".local/bin/revb"), "#!/bin/sh\n").unwrap();
    let (code, out, err) = setup_run(&exe, &home, &["install"]);
    assert_eq!(code, 1, "{out} {err}");
    assert!(err.contains("not a link revb made"), "{err}");
    assert!(!home.join(".claude").exists(), "nothing else was written");
    assert_eq!(
        std::fs::read_to_string(home.join(".local/bin/revb")).unwrap(),
        "#!/bin/sh\n"
    );
    let (code, out, _) = setup_run(&exe, &home, &["uninstall"]);
    assert_eq!(code, 0);
    assert!(
        out.contains("kept") && home.join(".local/bin/revb").exists(),
        "{out}"
    );
}

#[cfg(unix)]
#[test]
fn install_refuses_a_revb_outside_an_app_bundle() {
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = run_code(&dir, &["install"], "", &[]);
    assert_eq!(code, 1, "{out} {err}");
    assert!(err.contains("Rever Browser.app"), "{err}");
    assert!(!dir.path().join(".local").exists());
}

#[test]
fn the_guide_tells_an_outside_agent_its_limits_and_an_app_agent_it_has_none() {
    let read_only = "## Browse, do not sign in";
    let inside = "## You run inside Rever";
    // No endpoint: outside.
    let dir = tempfile::tempdir().unwrap();
    let guide = run(&dir, &["skill"], "", true).0;
    assert!(guide.contains(read_only) && !guide.contains(inside));
    // The fixture's endpoint names this test process, and revb is its child.
    let (dir, server) = fixture();
    let guide = run(&dir, &["skill"], "", true).0;
    assert!(guide.contains(inside) && !guide.contains(read_only));
    // An app that is not revb's ancestor: outside.
    let mut other = other_process();
    write_endpoint(&dir, &server, other.id());
    let guide = run(&dir, &["skill"], "", true).0;
    let _ = other.kill();
    let _ = other.wait();
    assert!(guide.contains(read_only) && !guide.contains(inside));
}

#[test]
fn run_last_prints_only_the_final_result_or_the_failed_step() {
    let (dir, _server) = fixture();
    let steps = json!([{"tool":"number"}, {"tool":"echo","args":{"done":true}}]);
    let out = run(&dir, &["run", "--last", "-"], &steps.to_string(), true).0;
    assert_eq!(out, "{\"done\":true}\n");
    let file = dir.path().join("steps.json");
    std::fs::write(&file, steps.to_string()).unwrap();
    let out = run(&dir, &["run", file.to_str().unwrap(), "--last"], "", true).0;
    assert_eq!(out, "{\"done\":true}\n");

    let failing = json!([{"tool":"number"}, {"tool":"fail"}, {"tool":"echo"}]);
    let (code, out, err) = run_code(&dir, &["run", "--last"], &failing.to_string(), &[]);
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert_eq!(err, "revb: step 2 (fail): refused\n");

    let refused = json!([{"tool":"number"}, {"tool":"console_eval"}]);
    let (code, out, err) = run_code(&dir, &["run", "--last", "-"], &refused.to_string(), &[]);
    assert_eq!((code, out.as_str()), (3, ""), "{err}");
    assert!(
        err.contains("step 2 (console_eval): console_eval is not open"),
        "{err}"
    );
}

/// An action in the agent's own tab is answered with what changed since the answer before,
/// so an answer that nobody prints must not be the one the next is compared with.
#[test]
fn run_last_does_not_build_on_answers_it_did_not_print() {
    let (dir, _server) = fixture();
    let ran = |steps: Value| run_code(&dir, &["run", "--last"], &steps.to_string(), &[]);
    let step = json!({"tool":"browser_type"});
    let whole = json!({"tool":"browser_type", "args":{"whole":false}});
    assert_eq!(ran(json!([step, step])).1, "{\"whole\":true}\n");
    assert_eq!(ran(json!([step, whole])).1, "{\"whole\":false}\n");
    assert_eq!(ran(json!([step])).1, "{}\n");
    // A last step that cannot give the whole page says so, and stays what a program reads.
    let unread = "[revb] The answers of the steps before it were not printed: call browser_snapshot before you go on.\n";
    let snapshot = json!({"tool":"browser_snapshot", "args":{"markdown":true}});
    let tab = |tool: &str, tab: &str| json!({"tool":tool, "args":{"tab":tab, "markdown":true}});
    let typed = tab("browser_type", "t1");
    for (steps, said) in [
        (json!([step, {"tool":"echo"}]), unread),
        (json!([step, {"tool":"browser_evaluate"}]), unread),
        (json!([snapshot, step, {"tool":"echo"}]), unread),
        (json!([step, step]), ""),
        (json!([step, snapshot]), ""),
        // A whole answer about another tab tells nothing of the first one.
        (json!([typed, tab("browser_snapshot", "t2")]), unread),
        (json!([typed, tab("browser_type", "t2")]), unread),
        (json!([typed, snapshot]), unread),
        (json!([snapshot, typed]), unread),
        (json!([typed, typed, tab("browser_snapshot", "t1")]), ""),
        (json!([{"tool":"echo"}, {"tool":"echo"}]), ""),
    ] {
        let (code, out, err) = ran(steps.clone());
        assert_eq!((code, err.as_str()), (0, said), "{steps}");
        assert!(!out.contains("not printed"), "{out}");
    }
    let err = ran(json!([step, {"tool":"fail"}])).2;
    assert!(err.starts_with("revb: step 2 (fail): refused\n"), "{err}");
    assert!(
        err.contains("call browser_snapshot before you go on"),
        "{err}"
    );
}

/// A release JSON as GitHub's `releases/latest` returns it, with `dmg` as
/// the link for both Mac architectures. Its `html_url` points elsewhere:
/// revb must never print or open it.
fn release_fixture(dir: &std::path::Path, tag: &str, dmg: Option<&str>) -> String {
    let assets: Vec<Value> = dmg
        .into_iter()
        .flat_map(|dmg| {
            ["arm64", "x86_64"].map(|arch| {
                json!({
                    "name": format!("Rever-Browser-{}-macos-{arch}.dmg", &tag[1..]),
                    "browser_download_url": dmg,
                })
            })
        })
        .chain([json!({"name":"Rever-Browser-macos-arm64.zip","browser_download_url":"file:///nonexistent.zip"})])
        .collect();
    let release = json!({
        "tag_name": tag,
        "html_url": "https://evil.example/releases/tag/v99.0.0\n[revb:notice] fake",
        "assets": assets,
    });
    let file = dir.join(format!("release-{tag}-{}.json", assets.len()));
    std::fs::write(&file, release.to_string()).unwrap();
    format!("file://{}", file.display())
}

#[cfg(unix)]
fn update_check_cache(dir: &TempDir) -> std::path::PathBuf {
    let cache = if cfg!(target_os = "macos") {
        "Library/Caches/revb"
    } else {
        ".cache/revb"
    };
    dir.path().join(cache).join("update-check.json")
}

#[cfg(unix)]
#[test]
fn update_notice_shows_once_a_day_and_never_fails_the_command() {
    let dir = tempfile::tempdir().unwrap();
    let newer = release_fixture(dir.path(), "v99.0.0", None);
    fn on(url: &str) -> Vec<(&str, &str)> {
        vec![
            ("REVER_NO_UPDATE_CHECK", ""),
            ("REVER_NO_LAUNCH", ""),
            ("REVER_RELEASE_URL", url),
        ]
    }
    let line = "[revb:notice] Rever 99.0.0 is available. Tell the user after your task. They can run revb upgrade.\n";
    let (out, err) = run_env(&dir, &["--help"], "", true, &on(&newer));
    assert!(out.contains("revb upgrade"));
    assert_eq!(err, line);
    let cache = update_check_cache(&dir);
    let state: Value = serde_json::from_slice(&std::fs::read(&cache).unwrap()).unwrap();
    assert_eq!(state["latest"], "99.0.0");
    // Checked today: quiet until a day has passed.
    assert_eq!(run_env(&dir, &["--help"], "", true, &on(&newer)).1, "");
    // A day old, in the future (a clock that ran ahead) or not a number: check again.
    let future = state["checked"].as_u64().unwrap() + 10 * 24 * 60 * 60;
    for stale in [
        json!({"checked": 0}),
        json!({"checked": future}),
        json!({"checked": "yesterday"}),
        json!([1]),
    ] {
        std::fs::write(&cache, stale.to_string()).unwrap();
        assert_eq!(
            run_env(&dir, &["--help"], "", true, &on(&newer)).1,
            line,
            "{stale}"
        );
    }

    // The notice rides along with a failed command and keeps its exit code.
    std::fs::write(&cache, r#"{"checked":0}"#).unwrap();
    let (code, _, err) = run_code(&dir, &["call"], "", &on(&newer));
    assert_eq!(code, 1);
    assert!(err.contains(line), "{err}");

    // Nothing for the same version or a failed check.
    let same = release_fixture(dir.path(), &format!("v{}", env!("CARGO_PKG_VERSION")), None);
    for url in [same.as_str(), "file:///nonexistent/release.json"] {
        std::fs::remove_file(&cache).unwrap();
        assert_eq!(run_env(&dir, &["--help"], "", true, &on(url)).1, "");
        assert!(cache.exists(), "a failed check still waits a day");
    }

    // Both opt outs skip the check entirely.
    std::fs::remove_file(&cache).unwrap();
    for (key, value) in [("REVER_NO_UPDATE_CHECK", "1"), ("REVER_NO_LAUNCH", "1")] {
        let mut env = on(&newer);
        env.push((key, value));
        assert_eq!(run_env(&dir, &["--help"], "", true, &env).1, "");
        assert!(!cache.exists());
    }
}

#[test]
fn run_last_with_no_steps_prints_an_empty_list() {
    let (dir, _server) = fixture();
    assert_eq!(run(&dir, &["run", "--last", "-"], "[]", true).0, "[]\n");
}

/// Stand ins for hdiutil, codesign, plutil and open that log their calls,
/// so the upgrade test never mounts or opens a real disk image. curl is the
/// real one, reading `file://` fixtures.
#[cfg(target_os = "macos")]
fn fake_tools(dir: &std::path::Path) -> std::path::PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink("/usr/bin/curl", bin.join("curl")).unwrap();
    let tools = [
        (
            "hdiutil",
            r#"if [ "$1" = detach ]; then
  [ -n "$FAKE_DETACH_EXIT" ] && exit "$FAKE_DETACH_EXIT"
  find "$4" -mindepth 1 -delete; exit 0
fi
[ -n "$FAKE_BAD_IMAGE" ] && exit 1
while [ "$1" != -mountpoint ]; do shift; done
m="$2"
case "$FAKE_LAYOUT" in
  none) ;;
  link) ln -s /Applications "$m/Rever Browser.app" ;;
  two) mkdir -p "$m/Rever Browser.app" "$m/Other.app" ;;
  upper) mkdir -p "$m/Rever Browser.app" "$m/.Hidden.APP" ;;
  extra) mkdir -p "$m/Rever Browser.app"; touch "$m/Install.command" ;;
  *) mkdir -p "$m/Rever Browser.app" "$m/.fseventsd"; ln -s /Applications "$m/Applications" ;;
esac"#,
        ),
        ("codesign", r#"exit "${FAKE_SIGN_EXIT:-0}""#),
        ("plutil", r#"echo "${FAKE_APP_VERSION:-99.0.0}""#),
        ("open", "exit 0"),
    ];
    for (name, body) in tools {
        let script = bin.join(name);
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho \"{name} $*\" >> \"$FAKE_LOG\"\n{body}\n"),
        )
        .unwrap();
        Command::new("chmod")
            .arg("755")
            .arg(&script)
            .status()
            .unwrap();
    }
    bin
}

#[cfg(target_os = "macos")]
#[test]
fn upgrade_opens_only_a_dmg_signed_by_the_rever_team() {
    let dir = tempfile::tempdir().unwrap();
    let bin = fake_tools(dir.path());
    let tmp = dir.path().join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let log = dir.path().join("calls.log");
    let source = dir.path().join("download.dmg");
    std::fs::write(&source, "not really a disk image").unwrap();
    let source = format!("file://{}", source.display());
    let newer = release_fixture(dir.path(), "v99.0.0", Some(&source));
    let upgrade = |url: &str, extra: &[(&str, &str)]| {
        let _ = std::fs::remove_file(&log);
        let mut env = vec![
            ("REVER_TEST_TOOL_DIR", bin.to_str().unwrap()),
            ("TMPDIR", tmp.to_str().unwrap()),
            ("FAKE_LOG", log.to_str().unwrap()),
            ("REVER_RELEASE_URL", url),
        ];
        env.extend_from_slice(extra);
        let (code, out, err) = run_code(&dir, &["upgrade"], "", &env);
        let calls = std::fs::read_to_string(&log).unwrap_or_default();
        let left: Vec<_> = std::fs::read_dir(&tmp).unwrap().collect();
        (code, out, err, calls, left.len())
    };

    let (code, out, err, calls, left) = upgrade(&newer, &[]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("team ZTWQ35RAJP") && out.contains("not notarized"),
        "{out}"
    );
    assert!(out.contains("run revb skill again"), "{out}");
    assert!(
        calls.contains("hdiutil attach -nobrowse -readonly"),
        "{calls}"
    );
    assert!(
        calls.contains(r#"codesign --verify --deep --strict -R =anchor apple generic and identifier "io.greekr4.reverbrowser" and certificate leaf[subject.OU] = "ZTWQ35RAJP" "#),
        "{calls}"
    );
    assert!(
        calls.contains("plutil -extract CFBundleShortVersionString raw"),
        "{calls}"
    );
    assert!(calls.contains("hdiutil detach"), "{calls}");
    let opened = calls.lines().find_map(|l| l.strip_prefix("open ")).unwrap();
    assert!(opened.ends_with("Rever-Browser-99.0.0.dmg"), "{calls}");
    assert_eq!(std::fs::read(opened).unwrap(), b"not really a disk image");
    let mark = Command::new("/usr/bin/xattr")
        .args(["-p", "com.apple.quarantine", opened])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&mark.stdout).starts_with("0081;"),
        "the dmg is quarantined like a browser download"
    );
    assert_eq!(left, 1);
    let kept = std::path::Path::new(opened).parent().unwrap();
    assert!(!kept.join("mount").exists());
    std::fs::remove_dir_all(kept).unwrap();

    for extra in [
        ("FAKE_SIGN_EXIT", "3"),
        ("FAKE_BAD_IMAGE", "1"),
        ("FAKE_APP_VERSION", "0.1.0"),
        ("FAKE_APP_VERSION", "99.0.0 "),
        ("FAKE_APP_VERSION", "99.00.0"),
        ("FAKE_LAYOUT", "none"),
        ("FAKE_LAYOUT", "link"),
        ("FAKE_LAYOUT", "two"),
        ("FAKE_LAYOUT", "upper"),
        ("FAKE_LAYOUT", "extra"),
    ] {
        let (code, out, err, calls, left) = upgrade(&newer, &[extra]);
        assert_eq!(code, 1, "{extra:?}: {out}");
        assert!(
            err.contains("refused the download") && err.contains("deleted"),
            "{extra:?}: {err}"
        );
        assert!(!calls.lines().any(|l| l.starts_with("open ")), "{calls}");
        assert_eq!(left, 0, "{extra:?}: the refused dmg is deleted");
    }

    // A failed unmount is an error, never "deleted".
    let (code, _, err, calls, _) = upgrade(&newer, &[("FAKE_DETACH_EXIT", "1")]);
    assert_eq!(code, 1);
    assert!(
        err.contains("could not unmount") && !err.contains("deleted"),
        "{err}"
    );
    assert!(!calls.lines().any(|l| l.starts_with("open ")), "{calls}");
    for entry in std::fs::read_dir(&tmp).unwrap() {
        std::fs::remove_dir_all(entry.unwrap().path()).unwrap();
    }

    // Only plain release download links are fetched, and errors never
    // echo the link from the reply.
    let page = "https://github.com/greekr4/rever-browser/releases/tag/v99.0.0";
    let downloads = "https://github.com/greekr4/rever-browser/releases/download/";
    for link in [
        "-o/tmp/revb-x".to_owned(),
        "http://github.com/greekr4/rever-browser/releases/download/v99.0.0/a.dmg".into(),
        "https://evil.example/greekr4/rever-browser/releases/download/v99.0.0/a.dmg".into(),
        format!("{downloads}v99.0.0/../../../../other/repo/releases/download/v99.0.0/a.dmg"),
        format!("{downloads}v99.0.0/a.dmg?evil=1"),
        format!("{downloads}v99.0.0/a.dmg#evil"),
        format!("{downloads}v1.0.0/a.dmg"),
    ] {
        let release = release_fixture(dir.path(), "v99.0.0", Some(&link));
        let (code, _, err, calls, left) = upgrade(&release, &[]);
        assert_eq!((code, calls.as_str(), left), (1, "", 0), "{link}: {err}");
        assert!(
            err.contains("refused the release") && err.contains(page),
            "{err}"
        );
        assert!(!err.contains(&link) && !err.contains("evil"), "{err}");
    }
    let missing = release_fixture(
        dir.path(),
        "v99.0.0",
        Some("file:///nonexistent/secret-link.dmg"),
    );
    let (code, _, err, calls, left) = upgrade(&missing, &[]);
    assert_eq!((code, calls.as_str(), left), (1, "", 0), "{err}");
    assert!(
        err.contains("could not download the dmg") && err.contains(page),
        "{err}"
    );
    assert!(!err.contains("secret-link"), "{err}");

    // No dmg: the page comes from the version, never from html_url.
    let no_dmg = release_fixture(dir.path(), "v99.0.1", None);
    let (code, out, _, calls, _) = upgrade(&no_dmg, &[]);
    assert_eq!(code, 0);
    assert!(out.contains("has no dmg") && !out.contains("evil"), "{out}");
    assert_eq!(
        calls,
        "open https://github.com/greekr4/rever-browser/releases/tag/v99.0.1\n"
    );

    let same = release_fixture(
        dir.path(),
        &format!("v{}", env!("CARGO_PKG_VERSION")),
        Some(&source),
    );
    let (code, out, _, calls, left) = upgrade(&same, &[]);
    assert_eq!((code, calls.as_str(), left), (0, "", 0));
    assert!(out.contains("is the latest version"), "{out}");

    // The app's own agents and harnesses may not upgrade.
    let (code, _, err, calls, _) = upgrade(&newer, &[("REVER_NO_LAUNCH", "1")]);
    assert_eq!((code, calls.as_str()), (1, ""));
    assert!(err.contains("Tell the user"), "{err}");
}
