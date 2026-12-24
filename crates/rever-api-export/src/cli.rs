//! Export, list, call and compare API bundles before opening a browser window.

use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rever_cli_spec::cli_spec::{Record, describe_cli};

use crate::bundle::{ApiBundle, LoadError};
use crate::call::{Credentials, KeptSignIn, Runner, Transport};
use crate::capture::Capture;
use crate::diff::compare;
use crate::folder::{API_JSON, Export, SIGN_IN_JSON, default_root, dropped_note, released_note};
use crate::send::Verified;

const USAGE: &str = "usage:
  rever api call <api.json> <command> [--flag value ...]
    Run one command of an API bundle and print the answer.
  rever api diff <old> <new>
    Compare two exports, each an api.json or its folder. The exit code is 0 when
    nothing changed, 1 when something did and 2 when one of them cannot be read.
  rever api export <site.json | capture.har> [--out <dir>] [--site <origin>]
    Write a CLI bundle from a saved site or HAR capture.
  rever api list <api.json> [command]
    List the commands of an API bundle with their flags, or one command.";

/// What an old `rever mcp ...` registration gets instead of a browser window.
const MCP_REMOVED: &str = "rever: MCP was removed. Use revb for the app, or rever api list and rever api call for a bundle.";

/// What `rever` was asked to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `rever api call <api.json> <command> [--flag value ...]`
    Call {
        bundle: PathBuf,
        command: String,
        flags: Vec<(String, String)>,
    },
    /// `rever api diff <old> <new>`
    Diff { old: PathBuf, new: PathBuf },
    /// `rever api export <file> [--out <dir>] [--site <origin>]`
    Export {
        input: PathBuf,
        out: PathBuf,
        site: Option<String>,
    },
    /// `rever api list <api.json> [command]`
    List {
        bundle: PathBuf,
        command: Option<String>,
    },
}

impl Command {
    /// The command in `words`, the arguments after `rever`. `Ok(None)` when they
    /// are outside the API CLI. `Err` is the usage to print.
    pub fn parse(words: &[&str]) -> Result<Option<Self>, String> {
        match words {
            ["mcp", ..] => Err(MCP_REMOVED.to_owned()),
            ["api", "call", rest @ ..] => call_command(rest).map(Some),
            ["api", "diff", old, new] => Ok(Some(Self::Diff {
                old: old.into(),
                new: new.into(),
            })),
            ["api", "export", rest @ ..] => export_command(rest).map(Some),
            ["api", "list", bundle] => Ok(Some(Self::List {
                bundle: bundle.into(),
                command: None,
            })),
            ["api", "list", bundle, command] => Ok(Some(Self::List {
                bundle: bundle.into(),
                command: Some((*command).to_owned()),
            })),
            ["api", ..] => Err(USAGE.to_owned()),
            _ => Ok(None),
        }
    }
}

/// `rever api call` from the words after `call`.
fn call_command(words: &[&str]) -> Result<Command, String> {
    let [bundle, command, rest @ ..] = words else {
        return Err(USAGE.to_owned());
    };
    let mut flags = Vec::new();
    let mut rest = rest.iter();
    while let Some(word) = rest.next() {
        let flag = word
            .strip_prefix("--")
            .filter(|flag| !flag.is_empty())
            .ok_or_else(|| USAGE.to_owned())?;
        let (name, value) = match flag.split_once('=') {
            Some((name, value)) if !name.is_empty() => (name.to_owned(), value.to_owned()),
            _ => {
                let value = *rest.next().ok_or_else(|| USAGE.to_owned())?;
                (flag.to_owned(), value.to_owned())
            }
        };
        flags.push((name, value));
    }
    Ok(Command::Call {
        bundle: bundle.into(),
        command: command.to_string(),
        flags,
    })
}

/// `rever api export` from the words after `export`.
fn export_command(words: &[&str]) -> Result<Command, String> {
    let [input, rest @ ..] = words else {
        return Err(USAGE.to_owned());
    };
    let (mut out, mut site) = (default_root(), None);
    let mut rest = rest.iter();
    while let Some(word) = rest.next() {
        let flag = word
            .strip_prefix("--")
            .filter(|flag| !flag.is_empty())
            .ok_or_else(|| USAGE.to_owned())?;
        let mut value = || rest.next().ok_or_else(|| USAGE.to_owned());
        match flag {
            "out" => out = PathBuf::from(value()?),
            "site" => site = Some((*value()?).to_owned()),
            _ => return Err(USAGE.to_owned()),
        }
    }
    Ok(Command::Export {
        input: input.into(),
        out,
        site,
    })
}

/// What one `rever api call` printed and how it ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
}

/// Run API subcommands. Return None for ordinary app arguments.
pub fn run(args: &[OsString], version: &str) -> Option<i32> {
    let words: Vec<&str> = args.iter().map(|arg| arg.to_str()).collect::<Option<_>>()?;
    match Command::parse(&words) {
        Ok(None) => None,
        Err(usage) => {
            eprintln!("{usage}");
            Some(2)
        }
        Ok(Some(command)) => Some(execute(command, version)),
    }
}

fn execute(command: Command, version: &str) -> i32 {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("rever: cannot start its runtime: {error}");
            return 1;
        }
    };
    match command {
        Command::Call {
            bundle,
            command,
            flags,
        } => {
            let runner = match open(&bundle) {
                Ok(opened) => opened.runner(Arc::new(Verified)),
                Err(error) => return print(failed(format!("rever api: {error}"))),
            };
            print(runtime.block_on(call(runner, &command, &flags)))
        }
        Command::Diff { old, new } => print(diff(&old, &new)),
        Command::Export { input, out, site } => print(export(
            &input,
            &out,
            site.as_deref(),
            now_ms(),
            &current_rever(),
            version,
        )),
        Command::List { bundle, command } => print(match ApiBundle::load(&bundle) {
            Ok(bundle) => list(&bundle, command.as_deref()),
            Err(error) => failed(format!("rever api: {error}")),
        }),
    }
}

/// `rever api list`: every command of the bundle with its flags, or one command.
pub fn list(bundle: &ApiBundle, command: Option<&str>) -> Output {
    let listed = describe_cli(&crate::folder::cli_data(bundle), command);
    let known = command.is_none_or(|command| bundle.endpoint(command).is_some());
    Output {
        stdout: format!("{}\n", listed.trim_end()),
        code: if known { 0 } else { 1 },
        ..Output::default()
    }
}

/// `rever api diff`: what changed from the export at `old` to the one at `new`, each an
/// `api.json` or its folder. 0 when nothing changed, 1 when something did, and 2 when
/// one of them cannot be read, so a script can tell a change from a failure.
pub fn diff(old: &Path, new: &Path) -> Output {
    let load = |path: &Path| match path.is_dir() {
        true => ApiBundle::load(&path.join(API_JSON)),
        false => ApiBundle::load(path),
    };
    match load(old).and_then(|old| Ok((old, load(new)?))) {
        Ok((old, new)) => {
            let diff = compare(&old, &new);
            Output {
                stdout: format!("{diff}\n"),
                code: if diff.is_same() { 0 } else { 1 },
                ..Output::default()
            }
        }
        Err(error) => Output {
            code: 2,
            ..failed(format!("rever api: {error}"))
        },
    }
}

/// `rever api export` of the capture file at `input`: the bundle folder under `out`,
/// written. The site is the one of `origin`, or the one with the most endpoints.
/// The generated guide uses the running executable and its version. Returns 0 once
/// the folder is written and its `api.json` reads back. The first line of stdout is
/// the folder.
pub fn export(
    input: &Path,
    out: &Path,
    origin: Option<&str>,
    now: u64,
    rever: &Path,
    version: &str,
) -> Output {
    let export = Capture::load(input).and_then(|capture| {
        let (site, calls) = capture.site(origin)?;
        let released = capture.released_bodies(&site.base_url);
        let mut bundle = ApiBundle::from_capture(site, calls);
        bundle.generator = format!("rever {version}");
        let mut export = Export::of_bundle(bundle, now, out, rever, None);
        export.note_released(released);
        let mut notes = vec![
            released_note(released),
            dropped_note(site.dropped),
            others_note(&capture.others(&site.base_url)),
        ];
        notes.retain(|note| !note.is_empty());
        Ok::<_, LoadError>((export, notes))
    });
    let (export, notes) = match export {
        Ok(export) => export,
        Err(error) => return failed(format!("rever api: {error}")),
    };
    if let Err(error) = export.write() {
        return failed(format!("rever api: {error}"));
    }
    let bundle = match ApiBundle::load(&export.api_json()) {
        Ok(bundle) => bundle,
        Err(error) => return failed(format!("rever api: {error}")),
    };
    let notes: String = notes.iter().map(|note| format!("{note}\n")).collect();
    Output {
        stdout: format!(
            "{}\n{} endpoint(s).\n{notes}\nList commands and flags:\n{}\n\nCall one from a terminal:\n{}\n\nSee README.md for details.\n",
            export.dir.display(),
            bundle.endpoints.len(),
            export.files.list_command,
            export.files.call_command,
        ),
        ..Output::default()
    }
}

/// What an export says of the `others`, the sites of the capture it did not write, each
/// with its number of endpoints: nothing when there are none.
fn others_note(others: &[(&str, usize)]) -> String {
    /// Sites named. A page can call dozens of trackers.
    const NAMED: usize = 10;
    if others.is_empty() {
        return String::new();
    }
    let named: Vec<String> = others
        .iter()
        .take(NAMED)
        .map(|(origin, endpoints)| format!("{origin} ({endpoints})"))
        .collect();
    let more = match others.len().saturating_sub(NAMED) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    format!(
        "The file holds {} other site(s) that are not in this export, here with their number of endpoints: {}{more}. Export one with --site <origin>.",
        others.len(),
        named.join(", ")
    )
}

/// The time now, in epoch milliseconds.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| u64::try_from(since.as_millis()).ok())
        .unwrap_or(0)
}

/// Use the running binary in the CLI examples.
fn current_rever() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("rever"))
}

/// A bundle file opened for its runners: the bundle, the sign-in it names, and the
/// sign-in an earlier sign-in call kept beside it.
pub(crate) struct Opened {
    bundle: ApiBundle,
    credentials: Credentials,
    kept: Option<Arc<KeptSignIn>>,
}

impl Opened {
    /// The runner of one command of the bundle over `transport`.
    pub(crate) fn runner(self, transport: Arc<dyn Transport>) -> Runner {
        Runner::new(self.bundle, self.credentials, transport).keeping_sign_in(self.kept)
    }
}

/// The bundle file at `path` and the sign-in it names. A sign-in file is named
/// relative to the bundle, so it sits in its folder.
pub(crate) fn open(path: &Path) -> Result<Opened, LoadError> {
    let bundle = ApiBundle::load(path)?;
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let credentials = Credentials::load(&bundle.auth, dir, &bundle.base_url, |variable| {
        std::env::var(variable).ok()
    })?;
    // A bundle that knows its sign-in call starts with the token an earlier call kept.
    let kept = bundle
        .sign_in
        .as_ref()
        .map(|_| Arc::new(KeptSignIn::read(dir.join(SIGN_IN_JSON), &bundle.base_url)));
    Ok(Opened {
        bundle,
        credentials,
        kept,
    })
}

/// `rever api call` of one command. 0 when the site answered, 1 when it did not.
pub async fn call(runner: Runner, command: &str, flags: &[(String, String)]) -> Output {
    let endpoint = match runner.command(command) {
        Ok(endpoint) => endpoint,
        Err(error) => return failed(format!("rever api: {error}")),
    };
    let flags: Record<String> = flags.iter().cloned().collect();
    match runner.call(endpoint, &flags).await {
        Ok(answer) => Output {
            stdout: format!("{answer}\n"),
            ..Output::default()
        },
        Err(error) => failed(format!("rever api: {error}")),
    }
}

/// A run that failed: it says why on stderr and exits 1.
fn failed(message: String) -> Output {
    Output {
        stderr: format!("{message}\n"),
        code: 1,
        ..Output::default()
    }
}

/// Prints `output` and answers its exit code.
fn print(output: Output) -> i32 {
    let _ = std::io::stdout().write_all(output.stdout.as_bytes());
    let _ = std::io::stderr().write_all(output.stderr.as_bytes());
    output.code
}

#[cfg(test)]
mod tests {
    use std::fs;

    use rstest::rstest;
    use serde_json::{Value, json};

    use super::*;
    use crate::test_support::{Fake, Scratch, bundle as fixture, flags, ok};

    fn call_of(command: &str, flags: &[(&str, &str)]) -> Command {
        Command::Call {
            bundle: "api.json".into(),
            command: command.to_owned(),
            flags: flags
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        }
    }

    mod parse {
        use super::*;

        #[test]
        fn arguments_that_are_not_a_subcommand_leave_the_app_alone() {
            assert_eq!(Command::parse(&[]), Ok(None));
            assert_eq!(
                Command::parse(&["https://example.com", "--panel=traffic"]),
                Ok(None)
            );
        }
        #[test]
        fn call_takes_the_bundle_the_command_and_its_flags() {
            assert_eq!(
                Command::parse(&[
                    "api",
                    "call",
                    "api.json",
                    "get-api-product-id0",
                    "--id0",
                    "7",
                    "--sig=a+b",
                ]),
                Ok(Some(call_of(
                    "get-api-product-id0",
                    &[("id0", "7"), ("sig", "a+b")]
                )))
            );
        }

        #[test]
        fn export_takes_a_capture_file_an_output_folder_and_a_site() {
            assert_eq!(
                Command::parse(&[
                    "api",
                    "export",
                    "capture.har",
                    "--out",
                    "/tmp/export",
                    "--site",
                    "https://a.test",
                ]),
                Ok(Some(Command::Export {
                    input: "capture.har".into(),
                    out: "/tmp/export".into(),
                    site: Some("https://a.test".to_owned()),
                }))
            );
        }

        #[test]
        fn export_writes_under_the_downloads_folder_unless_told_otherwise() {
            assert_eq!(
                Command::parse(&["api", "export", "site.json"]),
                Ok(Some(Command::Export {
                    input: "site.json".into(),
                    out: default_root(),
                    site: None,
                }))
            );
        }

        #[rstest]
        #[case::api_alone(&["api"][..])]
        #[case::call_without_a_command(&["api", "call", "api.json"][..])]
        #[case::a_flag_without_a_value(&["api", "call", "api.json", "c", "--id0"][..])]
        #[case::a_bare_word(&["api", "call", "api.json", "c", "id0", "7"][..])]
        #[case::an_empty_flag(&["api", "call", "api.json", "c", "--=7"][..])]
        #[case::export_without_a_file(&["api", "export"][..])]
        #[case::export_out_without_a_folder(&["api", "export", "a.har", "--out"][..])]
        #[case::export_site_without_an_origin(&["api", "export", "a.har", "--site"][..])]
        #[case::export_with_a_unknown_flag(&["api", "export", "a.har", "--writes"][..])]
        #[case::diff_with_one_export(&["api", "diff", "a.json"][..])]
        #[case::diff_with_more(&["api", "diff", "a.json", "b.json", "c.json"][..])]
        #[case::list_without_a_bundle(&["api", "list"][..])]
        #[case::list_with_more(&["api", "list", "a.json", "b", "c"][..])]
        fn a_wrong_subcommand_is_a_usage_error(#[case] words: &[&str]) {
            assert_eq!(Command::parse(words).expect_err("the usage"), USAGE);
        }

        #[rstest]
        #[case::serve(&["mcp", "serve", "api.json"][..])]
        #[case::alone(&["mcp"][..])]
        fn an_old_mcp_registration_is_refused(#[case] words: &[&str]) {
            assert_eq!(Command::parse(words).expect_err("refused"), MCP_REMOVED);
        }
    }

    #[tokio::test]
    async fn a_call_prints_the_answer_and_exits_zero() {
        let runner = Runner::new(
            fixture(),
            Credentials::None,
            Arc::new(Fake::answering(ok(r#"{"id":7}"#))),
        );
        let output = call(
            runner,
            "get-api-product-id0",
            &[("id0".to_owned(), "7".to_owned())],
        )
        .await;
        assert_eq!(
            output,
            Output {
                stdout: "HTTP 200\n{\"id\":7}\n".to_owned(),
                ..Output::default()
            }
        );
    }

    #[tokio::test]
    async fn a_refused_call_prints_why_and_exits_one() {
        let runner = Runner::new(fixture(), Credentials::None, Arc::new(Fake::default()));
        let output = call(runner, "post-api-items", &[]).await;
        assert_eq!(
            output,
            Output {
                stdout: String::new(),
                stderr: "rever api: writes disabled for this CLI. Set \"writes\": true in the bundle to allow it.\n".to_owned(),
                code: 1,
            }
        );
    }

    #[tokio::test]
    async fn a_command_the_bundle_does_not_have_exits_one() {
        let runner = Runner::new(fixture(), Credentials::None, Arc::new(Fake::default()));
        let output = call(runner, "nope", &[]).await;
        assert_eq!(
            (output.stdout.as_str(), output.stderr.as_str(), output.code),
            (
                "",
                "rever api: unknown command \"nope\". The bundle has get-api-product-id0 post-api-items.\n",
                1
            )
        );
    }

    /// The fixture with `post-api-items` as the call that signs in, as a file in `dir`.
    fn bundle_with_a_sign_in(dir: &Path) -> PathBuf {
        let mut value: Value = serde_json::from_str(crate::test_support::BUNDLE).expect("JSON");
        value["signIn"] = json!({ "command": "post-api-items" });
        let path = dir.join("api.json");
        fs::write(&path, value.to_string()).expect("writes the bundle");
        path
    }

    #[cfg(unix)]
    #[test]
    fn a_sign_in_kept_beside_the_bundle_is_read_at_start() {
        let scratch = Scratch::new("open-kept");
        let bundle = bundle_with_a_sign_in(scratch.path());
        let kept = scratch.path().join(SIGN_IN_JSON);
        crate::folder::write_private(
            &kept,
            r#"{"origin":"https://api.shop.test","headers":{"authorization":"Bearer kept"}}"#,
        )
        .expect("writes the kept sign-in");

        let opened = open(&bundle).expect("opens");
        let read = opened.bundle.endpoints[0].clone();
        let runner = opened.runner(Arc::new(Fake::default()));
        let request = runner.plan(&read, &flags(&[("id0", "7")])).expect("plans");

        assert_eq!(
            request
                .headers
                .iter()
                .find(|(name, _)| name == "authorization"),
            Some(&("authorization".to_owned(), "Bearer kept".to_owned()))
        );
    }

    #[test]
    fn a_kept_sign_in_of_a_bundle_without_a_sign_in_call_is_not_read() {
        let scratch = Scratch::new("open-unkept");
        let bundle = scratch.path().join("api.json");
        fs::write(&bundle, crate::test_support::BUNDLE).expect("writes the bundle");
        let kept = scratch.path().join(SIGN_IN_JSON);
        fs::write(&kept, r#"{"headers":{"authorization":"Bearer kept"}}"#).expect("writes");

        let opened = open(&bundle).expect("opens");
        let read = opened.bundle.endpoints[0].clone();
        let runner = opened.runner(Arc::new(Fake::default()));
        let request = runner.plan(&read, &flags(&[("id0", "7")])).expect("plans");

        assert!(
            !request
                .headers
                .iter()
                .any(|(name, _)| name == "authorization")
        );
    }

    #[test]
    fn a_bundle_that_is_not_there_is_named() {
        let Err(error) = open(Path::new("/no/such/api.json")) else {
            panic!("the file is not there");
        };
        assert_eq!(error.path, PathBuf::from("/no/such/api.json"));
    }

    mod list {
        use super::*;

        #[test]
        fn list_takes_a_bundle_and_one_command() {
            assert_eq!(
                Command::parse(&["api", "list", "api.json", "post-api-items"]),
                Ok(Some(Command::List {
                    bundle: "api.json".into(),
                    command: Some("post-api-items".to_owned()),
                }))
            );
            assert_eq!(
                Command::parse(&["api", "list", "api.json"]),
                Ok(Some(Command::List {
                    bundle: "api.json".into(),
                    command: None,
                }))
            );
        }

        #[test]
        fn list_prints_every_command_with_its_flags() {
            let output = list(&fixture(), None);
            let lines: Vec<&str> = output.stdout.lines().collect();
            assert_eq!(
                (
                    output.code,
                    lines[..5].to_vec(),
                    output.stdout.contains("--id0 string required path"),
                    output.stdout.contains("--zip"),
                ),
                (
                    0,
                    vec![
                        "api-shop-test  https://api.shop.test",
                        "writes: off",
                        "",
                        "get-api-product-id0",
                        "  GET /api/product/{id0}",
                    ],
                    true,
                    true,
                )
            );
        }

        #[test]
        fn list_prints_one_command_alone() {
            let output = list(&fixture(), Some("post-api-items"));
            assert_eq!(
                (
                    output.code,
                    output
                        .stdout
                        .contains("post-api-items\n  POST /api/items\n"),
                    output.stdout.contains("get-api-product-id0"),
                ),
                (0, true, false)
            );
        }

        #[test]
        fn a_command_the_bundle_does_not_have_exits_one() {
            let output = list(&fixture(), Some("nope"));
            assert_eq!(
                (output.code, output.stdout.contains("Unknown action: nope"),),
                (1, true)
            );
        }
    }

    mod diff {
        use super::*;
        use crate::test_support::{bundle_with, endpoint};

        /// An export folder of `scratch` named `name` whose bundle has a read of each of
        /// `paths`.
        fn exported(scratch: &Scratch, name: &str, paths: &[&str]) -> PathBuf {
            let endpoints = paths
                .iter()
                .map(|path| endpoint(&format!("get-{path}"), "GET", &format!("/{path}")))
                .collect();
            let folder = scratch.path().join(name);
            fs::create_dir_all(&folder).expect("makes the folder");
            let text = serde_json::to_string(&bundle_with("https://a.test", endpoints));
            fs::write(folder.join("api.json"), text.expect("writes")).expect("writes the bundle");
            folder
        }

        #[test]
        fn diff_takes_two_exports() {
            assert_eq!(
                Command::parse(&["api", "diff", "old", "new/api.json"]),
                Ok(Some(Command::Diff {
                    old: "old".into(),
                    new: "new/api.json".into(),
                }))
            );
        }

        #[test]
        fn a_new_route_is_printed_and_exits_one() {
            let scratch = Scratch::new("cli-diff");
            let old = exported(&scratch, "old", &["items"]);
            let new = exported(&scratch, "new", &["items", "orders"]);
            // A folder and the file in it are the same export.
            for (old, new) in [
                (old.clone(), new.clone()),
                (old.join("api.json"), new.join("api.json")),
            ] {
                let output = diff(&old, &new);
                assert_eq!((output.code, output.stderr.as_str()), (1, ""));
                assert!(
                    output
                        .stdout
                        .starts_with("New endpoints: 1\n  GET /orders  get-orders\n"),
                    "{}",
                    output.stdout
                );
            }
        }

        #[test]
        fn two_equal_exports_exit_zero() {
            let scratch = Scratch::new("cli-diff-same");
            let folder = exported(&scratch, "one", &["items"]);
            let output = diff(&folder, &folder);
            assert_eq!(output.code, 0);
            assert!(
                output
                    .stdout
                    .starts_with("No endpoint, flag, effect or credential header changed.\n"),
                "{}",
                output.stdout
            );
        }

        #[test]
        fn an_export_that_cannot_be_read_exits_two_and_is_named() {
            let scratch = Scratch::new("cli-diff-missing");
            let folder = exported(&scratch, "one", &["items"]);
            let empty = scratch.path().join("empty");
            fs::create_dir_all(&empty).expect("makes the folder");
            for (old, new) in [(&folder, &empty), (&empty, &folder)] {
                let output = diff(old, new);
                assert_eq!((output.code, output.stdout.as_str()), (2, ""));
                assert!(
                    output.stderr.starts_with(&format!(
                        "rever api: {}: cannot read it: ",
                        empty.join("api.json").display()
                    )),
                    "{}",
                    output.stderr
                );
            }
        }
    }

    mod export {
        use std::fs;

        use super::*;
        use crate::bundle::AuthMode;
        use crate::test_support::{Scratch, har, har_entry, site_file};

        /// 2026-12-10T00:00:00Z.
        const DAY: u64 = 1_796_860_800_000;
        /// The CLI path contains a space as it would in an app bundle.
        const REVER: &str = "/Applications/Rever Browser.app/Contents/MacOS/rever";
        const FOLDER: &str = "rever-api-a-test-2026-12-10";

        /// A HAR at `dir/capture.har` of one answered call to the site that carries
        /// a bearer token.
        fn token_har(dir: &Path) -> PathBuf {
            let path = dir.join("capture.har");
            fs::write(
                &path,
                har(&[har_entry(
                    Some("xhr"),
                    "GET",
                    "https://a.test/api/items",
                    200,
                    &[("Authorization", "Bearer SECRET")],
                )]),
            )
            .expect("writes the HAR");
            path
        }

        /// The export of `input` under `out` on the day of `DAY`.
        fn exported(input: &Path, out: &Path, origin: Option<&str>) -> Output {
            export(input, out, origin, DAY, Path::new(REVER), "1.2.3")
        }

        #[test]
        fn a_har_is_written_as_a_folder_whose_bundle_the_runner_reads() {
            let scratch = Scratch::new("cli-export-har");
            let output = exported(
                &token_har(scratch.path()),
                &scratch.path().join("out"),
                None,
            );
            let bundle = ApiBundle::load(&scratch.path().join("out").join(FOLDER).join("api.json"))
                .expect("the written bundle reads back");
            assert_eq!(
                (
                    output.code,
                    bundle.endpoints[0].command.name.as_str(),
                    bundle.auth.mode,
                    bundle.generator.as_str(),
                ),
                (0, "get-api-items", AuthMode::Env, "rever 1.2.3")
            );
        }

        #[test]
        fn stdout_starts_with_the_folder_and_shows_what_to_run_next() {
            let scratch = Scratch::new("cli-export-stdout");
            let out = scratch.path().join("out");
            let output = exported(&token_har(scratch.path()), &out, None);
            let folder = out.join(FOLDER);
            let api_json = folder.join("api.json");
            assert_eq!(
                output.stdout.lines().collect::<Vec<_>>(),
                [
                    folder.to_str().expect("UTF-8"),
                    "1 endpoint(s).",
                    "",
                    "List commands and flags:",
                    &format!("'{REVER}' api list '{}'", api_json.display()),
                    "",
                    "Call one from a terminal:",
                    &format!("'{REVER}' api call '{}' get-api-items", api_json.display()),
                    "",
                    "See README.md for details.",
                ]
            );
        }

        #[test]
        fn a_call_whose_body_was_released_is_named_in_stdout_and_the_readme() {
            let scratch = Scratch::new("cli-export-released");
            let mut entry = har_entry(Some("xhr"), "GET", "https://a.test/api/items", 200, &[]);
            entry["response"]["content"]["comment"] = rever_core::traffic::RELEASED_BODY.into();
            let input = scratch.path().join("capture.har");
            fs::write(&input, har(&[entry])).expect("writes the HAR");
            let out = scratch.path().join("out");
            let output = exported(&input, &out, None);
            let readme = fs::read_to_string(out.join(FOLDER).join("README.md")).expect("README");
            let said = "1 captured call(s) of this site had their response body released";
            assert!(
                output
                    .stdout
                    .lines()
                    .nth(2)
                    .is_some_and(|line| line.starts_with(said))
            );
            assert!(
                readme.contains("## Missing answers") && readme.contains(said),
                "{readme}"
            );
            // A capture that kept every body says nothing about it.
            let kept = exported(
                &token_har(scratch.path()),
                &scratch.path().join("kept"),
                None,
            );
            assert!(!kept.stdout.contains("body released"), "{}", kept.stdout);
        }

        #[test]
        fn the_other_sites_of_a_har_are_named_with_their_endpoints() {
            let scratch = Scratch::new("cli-export-others");
            let row = |url: String| har_entry(Some("xhr"), "GET", &url, 200, &[]);
            let mut rows: Vec<Value> = (0..3)
                .map(|n| row(format!("https://a.test/entry{n}")))
                .collect();
            rows.push(row("https://b.test/one".to_owned()));
            rows.extend((0..2).map(|n| row(format!("https://c.test/entry{n}"))));
            let input = scratch.path().join("capture.har");
            fs::write(&input, har(&rows)).expect("writes the HAR");
            let output = exported(&input, &scratch.path().join("out"), None);
            let lines: Vec<&str> = output.stdout.lines().collect();
            assert_eq!(
                lines[1..4],
                [
                    "3 endpoint(s).",
                    "The file holds 2 other site(s) that are not in this export, here with their number of endpoints: https://c.test (2), https://b.test (1). Export one with --site <origin>.",
                    "",
                ]
            );
            rows.extend((0..11).map(|n| row(format!("https://t{n}.test/x"))));
            fs::write(&input, har(&rows)).expect("writes the HAR");
            let output = exported(&input, &scratch.path().join("out"), Some("https://b.test"));
            let line = output.stdout.lines().nth(2).unwrap_or_default();
            assert!(
                line.starts_with("The file holds 13 other site(s)")
                    && line.contains(": https://a.test (3), https://c.test (2), ")
                    && line.contains(" and 3 more. "),
                "{line}"
            );
        }

        #[test]
        fn a_site_file_is_written_without_a_sign_in() {
            let scratch = Scratch::new("cli-export-site");
            let out = scratch.path().join("out");
            exported(&site_file(scratch.path()), &out, None);
            let bundle = ApiBundle::load(&out.join(FOLDER).join("api.json"))
                .expect("the written bundle reads back");
            assert_eq!(
                (bundle.auth.mode, bundle.generator.as_str()),
                (AuthMode::None, "rever 1.2.3")
            );
        }

        #[test]
        fn no_captured_secret_reaches_the_folder() {
            let scratch = Scratch::new("cli-export-secret");
            let out = scratch.path().join("out");
            exported(&token_har(scratch.path()), &out, None);
            for name in ["api.json", "api.curl.sh", "openapi.json", "README.md"] {
                let text =
                    fs::read_to_string(out.join(FOLDER).join(name)).expect("the file is there");
                assert!(!text.contains("SECRET"), "{name}: {text}");
            }
        }

        #[test]
        fn an_origin_the_capture_lacks_exits_one_and_names_the_file() {
            let scratch = Scratch::new("cli-export-origin");
            let input = token_har(scratch.path());
            let output = exported(&input, &scratch.path().join("out"), Some("https://b.test"));
            assert_eq!(
                (output.code, output.stdout.as_str(), output.stderr.as_str()),
                (
                    1,
                    "",
                    format!(
                        "rever api: {}: it holds no site of https://b.test. It holds https://a.test.\n",
                        input.display()
                    )
                    .as_str(),
                )
            );
        }

        #[test]
        fn a_file_that_is_not_a_capture_exits_one() {
            let scratch = Scratch::new("cli-export-neither");
            let input = scratch.path().join("notes.json");
            fs::write(&input, "{ not json").expect("writes the file");
            let output = exported(&input, &scratch.path().join("out"), None);
            assert_eq!(
                (
                    output.code,
                    output.stderr.starts_with(&format!(
                        "rever api: {}: neither a site file nor a HAR file: ",
                        input.display()
                    )),
                ),
                (1, true)
            );
        }
    }
}
