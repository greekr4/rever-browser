//! The files an older Rever wrote, read by this one: the site file of the Client tab, the
//! `api.json` of an export, its sign-in files and its folder. `fixtures/v0.3.7` has the first
//! two as the code of that tag writes them. No command of a file is lost, and none loads as
//! more of a read than its file says. A file that does not read is refused whole.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rever_cli_spec::cli_spec::{CliEffect, Record};
use serde_json::{Value, json};

use crate::bundle::ApiBundle;
use crate::call::{CallError, Credentials};
use crate::capture::{Capture, read_site};
use crate::cli;
use crate::folder::{
    API_CURL_SH, API_JSON, API_PREVIOUS_JSON, Export, GITIGNORE, README_MD, SECRETS_JSON,
    SIGN_IN_JSON, write_private,
};
use crate::test_support::{Fake, Scratch, flags, ok, runner};

const SITE: &str = include_str!("../fixtures/v0.3.7/site.json");
const API: &str = include_str!("../fixtures/v0.3.7/api.json");
/// What Include my sign-in wrote beside the export.
const SECRETS: &str = r#"{
  "origin": "https://shop.test",
  "capturedAt": "2026-12-23T04:26:40.000Z",
  "headers": {
    "cookie": "sid=made-up",
    "x-csrf-token": "made-up-pair"
  }
}
"#;
/// What the runner kept of a sign-in call.
const SIGN_IN: &str = r#"{
  "origin": "https://shop.test",
  "headers": {
    "authorization": "Bearer made-up-token"
  },
  "cookies": [
    {
      "name": "csrf",
      "value": "made-up-kept",
      "path": "/"
    }
  ]
}
"#;
/// 2026-12-23T04:26:40Z, the day of the files.
const DAY: u64 = 1_798_000_000_000;

fn value(text: &str) -> Value {
    serde_json::from_str(text).expect("the example is JSON")
}

/// Name, method, path and effect of every command of a file, in its order.
fn commands(file: &Value) -> Vec<String> {
    let endpoints = file["endpoints"].as_array().expect("endpoints");
    let command = |endpoint: &Value| {
        let word = |key: &str| {
            endpoint["command"][key]
                .as_str()
                .expect("a word")
                .to_owned()
        };
        [word("name"), word("method"), word("path"), word("effect")].join(" ")
    };
    endpoints.iter().map(command).collect()
}

/// `api.json` of 0.3.7 with the `auth` it had in an export with the sign-in of the user.
fn api_with_secrets() -> String {
    let mut api = value(API);
    api["auth"] = json!({ "mode": "file", "file": "secrets.json" });
    format!("{api:#}\n")
}

/// The folder of an export of 0.3.7 under `root`, with every file it can hold.
fn old_folder(root: &Path) -> PathBuf {
    let dir = root.join("rever-api-shop-test-2026-12-23");
    std::fs::create_dir_all(&dir).expect("makes the folder");
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).expect("writes");
    write(API_JSON, &api_with_secrets());
    write(README_MD, "# The API of shop.test\n");
    write(API_CURL_SH, "BASE='https://shop.test'\n");
    write(GITIGNORE, "secrets.json\nsign-in.json\n");
    write_private(&dir.join(SECRETS_JSON), SECRETS).expect("writes");
    write_private(&dir.join(SIGN_IN_JSON), SIGN_IN).expect("writes");
    dir
}

#[test]
fn a_site_file_of_0_3_7_is_exported_with_every_command() {
    let scratch = Scratch::new("old-site");
    let path = scratch.path().join("site.json");
    std::fs::write(&path, SITE).expect("writes the site file");
    let old = value(SITE);
    assert_eq!(commands(&old).len(), 17);

    let capture = Capture::load(&path).expect("reads the site file");
    let (site, _) = capture.site(None).expect("the site");
    assert_eq!(serde_json::to_value(site).expect("writes"), old);

    let out = scratch.path().join("out");
    let output = cli::export(&path, &out, None, DAY, Path::new("rever"), "0.0.0");
    assert_eq!((output.code, output.stderr.as_str()), (0, ""));
    let folder = output.stdout.lines().next().expect("the folder");
    let exported = ApiBundle::load(&Path::new(folder).join(API_JSON)).expect("reads back");
    let exported = serde_json::to_value(exported).expect("writes");
    assert_eq!(commands(&exported), commands(&old));
}

#[test]
fn an_api_json_of_0_3_7_loads_whole_and_runs_none_of_its_writes() {
    let bundle = ApiBundle::from_json(API).expect("reads");
    assert_eq!(serde_json::to_value(&bundle).expect("writes"), value(API));
    let listed = cli::list(&bundle, None).stdout;
    let (runner, _) = runner(&bundle, Credentials::None, ok("{}"));
    let mut ran = Vec::new();
    for endpoint in &runner.bundle().endpoints {
        let command = &endpoint.command;
        assert!(
            listed.contains(&format!("\n{}\n", command.name)),
            "{listed}"
        );
        let filled: Record<String> = command
            .params
            .keys()
            .map(|name| (name.clone(), "7".to_owned()))
            .collect();
        match runner.plan(endpoint, &filled) {
            Ok(_) => ran.push(command.name.as_str()),
            Err(CallError::WritesDisabled(_)) => assert_ne!(command.effect, CliEffect::Read),
            // A socket, an open stream and a multipart form.
            Err(error) => assert!(endpoint.not_callable().is_some(), "{error}"),
        }
    }
    // The sign-in is the one write that runs while writes are off, as it did in 0.3.7.
    assert_eq!(
        ran,
        [
            "get-api-items",
            "get-posts-id0-edit",
            "head-api-ping",
            "post-api-auth-login",
            "get-api-auth-csrf",
            "get-reports-id0pdf",
        ]
    );
}

#[test]
fn the_sign_in_files_of_0_3_7_still_sign_the_calls_in() {
    let scratch = Scratch::new("old-secrets");
    let dir = old_folder(scratch.path());
    let sent = |command: &str| -> Record<String> {
        let opened = cli::open(&dir.join(API_JSON)).expect("opens");
        let runner = opened.runner(Arc::new(Fake::default()));
        let endpoint = runner.command(command).expect("the command");
        let request = runner.plan(endpoint, &flags(&[])).expect("plans");
        request.headers.into_iter().collect()
    };
    let read = sent("get-api-items");
    assert_eq!(read["cookie"], "sid=made-up");
    // The pair goes to the command that lists it, and the kept token to none: the export
    // brought a sign-in of its own.
    assert!(!read.contains_key("x-csrf-token") && !read.contains_key("authorization"));

    // The same folder without the sign-in of the user: what the sign-in call kept goes.
    let mut api = value(API);
    api["auth"] = json!({ "mode": "none" });
    api["writes"] = json!(true);
    std::fs::write(dir.join(API_JSON), api.to_string()).expect("writes");
    let write = sent("post-api-items");
    assert_eq!(write["authorization"], "Bearer made-up-token");
    assert_eq!(write["cookie"], "csrf=made-up-kept");
    assert_eq!(write["x-csrf-token"], "made-up-kept");
}

#[test]
fn an_export_into_a_folder_of_0_3_7_keeps_its_files_and_every_effect() {
    let scratch = Scratch::new("old-folder");
    let dir = old_folder(scratch.path());
    let path = scratch.path().join("site.json");
    std::fs::write(&path, SITE).expect("writes the site file");
    let site = read_site(&path).expect("reads the site file");
    let export = Export::of_site(
        &site,
        "rever 0.3.9".to_owned(),
        DAY,
        scratch.path(),
        Path::new("rever"),
    );
    assert_eq!(export.dir, dir);
    export.write().expect("writes");

    let read = |name: &str| std::fs::read_to_string(dir.join(name)).expect("reads");
    assert_eq!(read(API_PREVIOUS_JSON), api_with_secrets());
    assert_eq!(
        (read(SECRETS_JSON), read(SIGN_IN_JSON)),
        (SECRETS.into(), SIGN_IN.into())
    );
    assert_eq!(read(GITIGNORE), "secrets.json\nsign-in.json\n");
    let diff = cli::diff(&dir.join(API_PREVIOUS_JSON), &dir);
    assert!(
        diff.code == 0
            && diff
                .stdout
                .starts_with("No endpoint, flag, effect or credential header changed."),
        "{}{}",
        diff.stdout,
        diff.stderr
    );
}

/// `text` as a file at `name` of `scratch`.
fn file(scratch: &Scratch, name: &str, text: &str) -> PathBuf {
    let path = scratch.path().join(name);
    std::fs::write(&path, text).expect("writes");
    path
}

#[test]
fn a_file_with_a_broken_command_is_refused_whole_and_named() {
    let scratch = Scratch::new("old-broken");
    for (name, whole) in [("site.json", SITE), ("api.json", API)] {
        let half = &whole[..whole.len() / 2];
        for broken in [
            half.to_owned(),
            whole.replacen(r#""effect": "write""#, r#""effect": "wirte""#, 1),
            whole.replacen(r#""effect": "write""#, r#""effect": null"#, 1),
            whole.replacen(r#""effect": "write","#, "", 1),
            whole.replacen(r#""path": "/login","#, "", 1),
            // A kind of call only a later Rever knows.
            whole.replacen(r#""kind": "webSocket""#, r#""kind": "webTransport""#, 1),
            whole.replacen(r#""version": 1"#, r#""version": 2"#, 1),
        ] {
            assert_ne!(broken, whole);
            let path = file(&scratch, name, &broken);
            let error = match name {
                "site.json" => read_site(&path)
                    .map(|_| ())
                    .expect_err("a broken site file"),
                _ => ApiBundle::load(&path)
                    .map(|_| ())
                    .expect_err("a broken bundle"),
            };
            assert_eq!(error.path, path);
        }
    }
    // Without its sign-in file an export with one makes no call at all.
    let dir = old_folder(scratch.path());
    write_private(&dir.join(SECRETS_JSON), &SECRETS[..60]).expect("writes");
    let Err(error) = cli::open(&dir.join(API_JSON)) else {
        panic!("a broken sign-in file");
    };
    assert_eq!(error.path, dir.join(SECRETS_JSON));
}

/// What an edit by hand can add to a command does not cost the command.
#[test]
fn a_broken_extra_of_a_command_is_dropped_and_the_command_stays() {
    let scratch = Scratch::new("old-extra");
    for (name, whole) in [("site.json", SITE), ("api.json", API)] {
        let edited = whole.replacen(
            r#""sessionHeaders": [],"#,
            r#""sessionHeaders": [], "extract": { "selector": 5 }, "fixedHeaders": { "cookie": "sid=1" }, "later": true,"#,
            1,
        );
        assert_ne!(edited, whole);
        let path = file(&scratch, name, &edited);
        let loaded = match name {
            "site.json" => serde_json::to_value(read_site(&path).expect("reads")),
            _ => serde_json::to_value(ApiBundle::load(&path).expect("reads")),
        };
        assert_eq!(loaded.expect("writes"), value(whole), "{name}");
    }
}
