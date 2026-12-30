//! Export, list, call, check and compare API bundles, also with an OpenAPI file, before
//! opening a browser window.

use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rever_cli_spec::cli_spec::{CliEffect, Record, describe_cli, run_effect};

use crate::bundle::{ApiBundle, LoadError};
use crate::call::{Answer, CallError, Credentials, KeptSignIn, Runner, Transport};
use crate::capture::Capture;
use crate::check;
use crate::diff::compare;
use crate::folder::{API_JSON, Export, SIGN_IN_JSON, default_root, dropped_note, released_note};
use crate::pick::{Pick, one_line};
use crate::send::Verified;
use crate::undocumented;

const USAGE: &str = "usage:
  rever api call <api.json> [--fields a,b] [--limit n] <command> [--flag value ...]
    Run one command of an API bundle. stdout gets the body of the answer and nothing
    else. stderr gets a line HTTP <status>, where a redirect led, and every note.
    --fields and --limit go in front of the command name. Behind it every flag is one
    of the API, also one that is called --limit. --fields keeps the names you give and
    what leads to them, as near to the top of a JSON answer as all of them are found, so
    in a list those of each entry. A read whose list is empty, such as a search without
    hits, cannot tell whether a name is right: it is printed whole, with a note and exit
    code 0. --limit keeps the first entries of each list, but not of the lists inside of
    an entry. Only a 2xx answer is filtered. One that is no JSON is printed as it came,
    with a note and exit code 1.
    A body is cut at 64 KiB, with a note and exit code 1. At most 512 KiB are read, or two
    seconds of an open stream, and --fields and --limit need an answer that was read to
    its end. A body that is not UTF-8 text, such as an image, loses bytes, with a note and
    exit code 1.
  rever api check <api.json> [--values <file.json>] [--only <command>] [--json]
    Ask each command that reads, one after the other, and say whether it still answers
    as the export says. It asks no question. The first argument is an api.json or its
    folder. It sends GET, HEAD and OPTIONS only, and leaves out what it can recognize as
    a write by a word in the address or an input, such as delete or archive. It cannot
    recognize all of them. A redirect to such an address is not followed. --only asks a
    single command, also one that was left out for a word like archive, but none with a
    word like delete.
    An export holds no values. A command that needs an input takes it from a file of
    yours, as {\"get-items-id0\": {\"id0\": \"7\"}}. No export ever holds that file.
    What counts as a change: another kind of status (200 to 500), or more than half of
    the known names gone from the answer. A name that is missing alone is only told,
    since one answer often lacks what another one had. After a 400, a 422 or missing
    names it says \"cannot tell\" when an input that the command knows was not given,
    and so it does when a variable of the sign-in is not set.
    What it does not see: names deeper down, the entries of a list, values, and an error
    that comes with a 200 and the usual names. \"same status\" says that there was nothing
    but the status to compare. Reads that are sent with POST, such as GraphQL, downloads
    and open connections are \"not checked\".
  rever api diff <old> <new>
    Compare two exports, each an api.json or its folder.
  rever api diff <openapi.json> <api.json>
    List the calls of an export that are not in an OpenAPI file of the site. The two files
    can come in any order. The OpenAPI file has to be JSON, version 3 or Swagger 2.0. Only
    methods and paths are compared. A call that may be in the file is under \"Not sure\",
    with the reason: /users/export is /users/{id} of the file only if export is an id.
  rever api export <site.json | capture.har> [--out <dir>] [--site <origin>]
    Write a CLI bundle from a saved site or HAR capture.
  rever api list <api.json> [command]
    List the commands of an API bundle with their flags, or one command.

exit codes:
  0  call: a 2xx or 3xx answer. diff: nothing changed, or with an OpenAPI file, every call
     is in it or \"Not sure\". check: nothing changed in the commands that it asked. Its
     last line says how many that were.
  1  call: a 4xx or 5xx answer, no answer, one that was cut or is no text, or one that
     --fields and --limit do not fit. check and diff: something changed, or with an
     OpenAPI file, a call is not in it.
  2  It could not run and sent nothing: a wrong command, flag or file. call: also when no
     connection to the site came about, or none in 10 seconds. check: nothing changed,
     but a command that was asked gave no verdict (signed out, rate limited, no answer,
     cannot tell), or none was asked.";

/// What an old `rever mcp ...` registration gets instead of a browser window.
const MCP_REMOVED: &str = "rever: MCP was removed. Use revb for the app, or rever api list and rever api call for a bundle.";

/// What `rever` was asked to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `rever api call <api.json> [--fields a,b] [--limit n] <command> [--flag value ...]`
    Call {
        bundle: PathBuf,
        pick: Pick,
        command: String,
        flags: Vec<(String, String)>,
    },
    /// `rever api check <api.json> [--values <file>] [--only <command>] [--json]`
    Check {
        bundle: PathBuf,
        values: Option<PathBuf>,
        only: Option<String>,
        json: bool,
    },
    /// `rever api diff <old> <new>`, where one of them can be an OpenAPI file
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
            ["api", "check", rest @ ..] => check_command(rest).map(Some),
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

/// The name and the value of the flag `word`, which is `--name=value` or takes the next of
/// `rest`.
fn flag<'a>(word: &'a str, rest: &mut std::slice::Iter<'_, &'a str>) -> Option<(&'a str, &'a str)> {
    let flag = word.strip_prefix("--").filter(|flag| !flag.is_empty())?;
    match flag.split_once('=') {
        Some((name, value)) if !name.is_empty() => Some((name, value)),
        _ => Some((flag, *rest.next()?)),
    }
}

/// `rever api call` from the words after `call`.
fn call_command(words: &[&str]) -> Result<Command, String> {
    let mut rest = words.iter();
    let mut pick = Pick::default();
    let mut named = Vec::new();
    // Up to the command name every flag is an option of this program.
    while named.len() < 2 {
        let word = *rest.next().ok_or(USAGE)?;
        if !word.starts_with("--") {
            named.push(word);
            continue;
        }
        let (name, value) = flag(word, &mut rest).ok_or(USAGE)?;
        match name {
            "fields" => {
                let fields = value.split(',').map(str::trim);
                pick.fields
                    .extend(fields.filter(|it| !it.is_empty()).map(str::to_owned));
                if pick.fields.is_empty() {
                    return Err("rever api: --fields needs names, as in --fields name,price".into());
                }
            }
            "limit" => {
                let limit = value.parse::<usize>().ok().filter(|limit| *limit > 0);
                pick.limit = Some(limit.ok_or("rever api: --limit needs a whole number above 0")?);
            }
            _ => {
                return Err(format!(
                    "rever api: unknown option --{name}. In front of the command name go --fields and --limit, and behind it the flags of the API."
                ));
            }
        }
    }
    let mut flags = Vec::new();
    while let Some(word) = rest.next() {
        let (name, value) = flag(word, &mut rest).ok_or(USAGE)?;
        flags.push((name.to_owned(), value.to_owned()));
    }
    Ok(Command::Call {
        bundle: named[0].into(),
        pick,
        command: named[1].to_owned(),
        flags,
    })
}

/// `rever api check` from the words after `check`.
fn check_command(words: &[&str]) -> Result<Command, String> {
    let (mut bundle, mut values, mut only, mut json) = (None, None, None, false);
    let mut rest = words.iter();
    while let Some(word) = rest.next() {
        if *word == "--json" {
            json = true;
        } else if word.starts_with("--") {
            match flag(word, &mut rest).ok_or(USAGE)? {
                ("values", file) => values = Some(file.into()),
                ("only", command) => only = Some(command.to_owned()),
                _ => return Err(USAGE.to_owned()),
            }
        } else if bundle.replace(PathBuf::from(word)).is_some() {
            return Err(USAGE.to_owned());
        }
    }
    Ok(Command::Check {
        bundle: bundle.ok_or(USAGE)?,
        values,
        only,
        json,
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
        match flag(word, &mut rest).ok_or(USAGE)? {
            ("out", dir) => out = PathBuf::from(dir),
            ("site", origin) => site = Some(origin.to_owned()),
            _ => return Err(USAGE.to_owned()),
        }
    }
    Ok(Command::Export {
        input: input.into(),
        out,
        site,
    })
}

/// What one `rever api` command prints and how it ends.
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
            return 2;
        }
    };
    match command {
        Command::Call {
            bundle,
            pick,
            command,
            flags,
        } => {
            let runner = match open(&bundle) {
                Ok(opened) => opened.runner(Arc::new(Verified)),
                Err(error) => return print(failed(format!("rever api: {error}"))),
            };
            print(runtime.block_on(call(runner, &pick, &command, &flags)))
        }
        Command::Check {
            bundle,
            values,
            only,
            json,
        } => {
            let opened = match open(&bundle) {
                Ok(opened) => opened,
                Err(error) => return print(failed(format!("rever api: {error}"))),
            };
            let values = match values.map(|file| read_values(&file, &opened.bundle)) {
                Some(Err(error)) => return print(failed(format!("rever api: {error}"))),
                Some(Ok(values)) => values,
                None => Record::new(),
            };
            let runner = opened.runner(Arc::new(Verified));
            // A site can take its time, so a line is printed as soon as it is known.
            let each = |checked: &check::Checked| {
                if !json {
                    print(Output {
                        stdout: format!("{checked}\n"),
                        ..Output::default()
                    });
                }
            };
            print(
                match runtime.block_on(check::check(runner, &values, only.as_deref(), each)) {
                    Ok(report) => Output {
                        stdout: if json {
                            report.json()
                        } else {
                            report.summary()
                        },
                        code: report.code(),
                        ..Output::default()
                    },
                    Err(error) => failed(format!("rever api: {error}")),
                },
            )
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
        code: if known { 0 } else { 2 },
        ..Output::default()
    }
}

/// `rever api diff`: what changed from the export at `old` to the one at `new`, each an
/// `api.json` or its folder. 0 when nothing changed, 1 when something did, and 2 when
/// one of them cannot be read, so a script can tell a change from a failure. When one is an
/// OpenAPI file, it says which calls of the other are not in it, and ends with 1 when some are.
pub fn diff(old: &Path, new: &Path) -> Output {
    let (old, new) = (file_of(old), file_of(new));
    // An OpenAPI file is neither the older nor the newer one, so it can come first or last.
    for (file, export) in [(&old, &new), (&new, &old)] {
        match undocumented::of_files(file, export) {
            Ok(None) => {}
            Ok(Some(found)) => {
                return Output {
                    stdout: format!("{found}\n"),
                    code: if found.calls.is_empty() { 0 } else { 1 },
                    ..Output::default()
                };
            }
            Err(error) => return failed(one_line(&format!("rever api: {error}"))),
        }
    }
    match ApiBundle::load(&old).and_then(|old| Ok((old, ApiBundle::load(&new)?))) {
        Ok((old, new)) => {
            let diff = compare(&old, &new);
            Output {
                stdout: format!("{diff}\n"),
                code: if diff.is_same() { 0 } else { 1 },
                ..Output::default()
            }
        }
        Err(error) => failed(format!("rever api: {error}")),
    }
}

/// The `api.json` that `path` names: itself, or the one in it when it is a folder.
fn file_of(path: &Path) -> PathBuf {
    match path.is_dir() {
        true => path.join(API_JSON),
        false => path.to_owned(),
    }
}

/// The inputs of a check in the file at `path`.
fn read_values(path: &Path, bundle: &ApiBundle) -> Result<Record<Record<String>>, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read it: {error}"))
        .and_then(|text| check::values(&text, bundle))
        .map_err(|error| format!("{}: {error}", path.display()))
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

/// The bundle file at `path`, or in the folder `path`, and the sign-in it names. A sign-in
/// file is named relative to the bundle, so it sits in its folder.
pub(crate) fn open(path: &Path) -> Result<Opened, LoadError> {
    let path = file_of(path);
    let bundle = ApiBundle::load(&path)?;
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

/// The most bytes of a body that are printed.
const BODY_MAX: usize = 64 * 1024;

/// `rever api call` of one command: the part of the answer that `pick` asks for.
pub async fn call(
    runner: Runner,
    pick: &Pick,
    command: &str,
    flags: &[(String, String)],
) -> Output {
    let flags: Record<String> = flags.iter().cloned().collect();
    let mut unset = Vec::new();
    let answered = match runner.command(command) {
        Ok(endpoint) => {
            let answer = runner.call(endpoint, &flags).await;
            // An answer has these lines in its notes. A call that cannot be planned has none.
            if answer.is_err()
                && let Ok(request) = runner.plan(endpoint, &flags)
            {
                unset = runner.unset_variables(&request);
            }
            answer.map(|answer| shown(answer, pick, run_effect(&endpoint.command, &flags)))
        }
        Err(error) => Err(error),
    };
    match answered {
        Ok(output) => output,
        Err(error) => {
            let more = match &error {
                CallError::UnknownFlag(name, _) if Pick::OPTIONS.contains(&name.as_str()) => {
                    format!(" The --{name} of rever goes in front of the command name.")
                }
                _ => String::new(),
            };
            unset.push(format!("rever api: {error}{more}"));
            Output {
                code: if error.was_sent() { 1 } else { 2 },
                ..failed(unset.join("\n"))
            }
        }
    }
}

/// What is printed of `answer`: the body on stdout, and on stderr its status and whatever
/// there is to say. 0 for a 2xx or a 3xx whose body is whole. Never 2: the call was sent.
fn shown(answer: Answer, pick: &Pick, effect: CliEffect) -> Output {
    let mut said = vec![format!("HTTP {}", answer.status)];
    if let Some(address) = &answer.led_to {
        said.push(format!(
            "The site redirected the call to {}.",
            one_line(address)
        ));
    }
    said.extend(answer.notes);
    let mut code = if matches!(answer.status, 200..=399) {
        0
    } else {
        1
    };
    let mut body = answer.body;
    // A refusal is no place to look for the names of a good answer.
    let filtered = matches!(answer.status, 200..=299) && !pick.is_all();
    if filtered && !body.trim().is_empty() {
        match serde_json::from_str(&body) {
            // shortcut: a number with more than 17 digits is rounded; keep the raw text of
            // each value when an API sends such numbers outside of quotes.
            Ok(value) => match pick.of(value, effect) {
                Ok((value, note)) => {
                    body = value.to_string();
                    said.extend(note);
                }
                Err(error) => {
                    said.push(format!("rever api: {error}"));
                    code = 1;
                    // A read can be sent again. The answer of a write comes once.
                    if effect == CliEffect::Read {
                        body.clear();
                    }
                }
            },
            Err(_) => {
                let why = match answer.cut {
                    true => "The answer was not read to its end",
                    false => "The answer is no JSON",
                };
                said.push(format!("{why}, so --fields and --limit left it as it is."));
                code = 1;
            }
        }
    }
    if answer.lossy {
        said.push("The body is not UTF-8 text, so some of its bytes were replaced.".to_owned());
        code = 1;
    }
    let kept = body.floor_char_boundary(BODY_MAX);
    if kept < body.len() {
        body.truncate(kept);
        let more = match pick.is_all() && !answer.cut {
            true => " --fields and --limit in front of the command name make it shorter.",
            false => "",
        };
        said.push(format!(
            "The body was cut at 64 KiB, so it is not whole.{more}"
        ));
        code = 1;
    } else if answer.cut {
        said.push("This is the start of the body. It goes on after that.".to_owned());
        code = 1;
    }
    if !body.is_empty() && !body.ends_with('\n') {
        body.push('\n');
    }
    Output {
        stdout: body,
        stderr: format!("{}\n", said.join("\n")),
        code,
    }
}

/// A command that could not run: it says why on stderr and exits 2.
fn failed(message: String) -> Output {
    Output {
        stderr: format!("{message}\n"),
        code: 2,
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
    use crate::call::Reply;
    use crate::test_support::{Fake, Scratch, bundle as fixture, flags, ok};

    fn call_of(command: &str, flags: &[(&str, &str)]) -> Command {
        Command::Call {
            bundle: "api.json".into(),
            pick: Pick::default(),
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

        #[rstest]
        #[case::behind_the_bundle(&["api", "call", "api.json", "--fields", "name, price", "--limit=10", "get-items", "--limit", "3"][..])]
        #[case::in_front_of_the_bundle(&["api", "call", "--limit", "10", "--fields=name", "--fields", "price", "api.json", "get-items", "--limit=3"][..])]
        fn options_go_in_front_of_the_command_and_flags_of_the_api_behind_it(
            #[case] words: &[&str],
        ) {
            assert_eq!(
                Command::parse(words),
                Ok(Some(Command::Call {
                    bundle: "api.json".into(),
                    pick: Pick {
                        fields: vec!["name".to_owned(), "price".to_owned()],
                        limit: Some(10),
                    },
                    command: "get-items".to_owned(),
                    flags: vec![("limit".to_owned(), "3".to_owned())],
                }))
            );
        }

        #[rstest]
        #[case::another_option(&["--q", "Rust"][..], "unknown option --q")]
        #[case::no_names(&["--fields", " ,"][..], "--fields needs names")]
        #[case::no_entries(&["--limit", "0"][..], "--limit needs a whole number")]
        #[case::no_number(&["--limit", "ten"][..], "--limit needs a whole number")]
        fn an_option_that_does_not_fit_says_why(#[case] options: &[&str], #[case] said: &str) {
            let words = [&["api", "call", "api.json"], options, &["get-items"]].concat();
            let error = Command::parse(&words).expect_err("refused");
            assert!(error.starts_with(&format!("rever api: {said}")), "{error}");
        }

        #[test]
        fn check_takes_a_bundle_a_values_file_and_one_command() {
            assert_eq!(
                Command::parse(&[
                    "api",
                    "check",
                    "api.json",
                    "--values",
                    "v.json",
                    "--only=get-items",
                    "--json",
                ]),
                Ok(Some(Command::Check {
                    bundle: "api.json".into(),
                    values: Some("v.json".into()),
                    only: Some("get-items".to_owned()),
                    json: true,
                }))
            );
            assert_eq!(
                Command::parse(&["api", "check", "folder"]),
                Ok(Some(Command::Check {
                    bundle: "folder".into(),
                    values: None,
                    only: None,
                    json: false,
                }))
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
        #[case::an_option_and_no_command(&["api", "call", "api.json", "--limit", "3"][..])]
        #[case::check_without_a_bundle(&["api", "check", "--json"][..])]
        #[case::check_with_two(&["api", "check", "a.json", "b.json"][..])]
        #[case::check_with_an_unknown_option(&["api", "check", "a.json", "--write", "x"][..])]
        #[case::check_values_without_a_file(&["api", "check", "a.json", "--values"][..])]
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

    /// `rever api call` of the read of the fixture, which is answered with `reply`.
    async fn called(pick: &Pick, reply: Reply) -> Output {
        let runner = Runner::new(
            fixture(),
            Credentials::None,
            Arc::new(Fake::answering(reply)),
        );
        let id = [("id0".to_owned(), "7".to_owned())];
        call(runner, pick, "get-api-product-id0", &id).await
    }

    fn printed(stdout: &str, stderr: &str, code: i32) -> Output {
        Output {
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
            code,
        }
    }

    fn fields(names: &[&str]) -> Pick {
        Pick {
            fields: names.iter().map(|name| (*name).to_owned()).collect(),
            limit: None,
        }
    }

    #[rstest]
    #[case::ok(200, 0)]
    #[case::created(201, 0)]
    #[case::a_redirect(302, 0)]
    #[case::not_found(404, 1)]
    #[case::broken(500, 1)]
    #[tokio::test]
    async fn stdout_has_the_body_alone_and_the_code_tells_an_answer_from_a_refusal(
        #[case] status: u16,
        #[case] code: i32,
    ) {
        let reply = Reply {
            status,
            ..ok(r#"{"id":7}"#)
        };
        assert_eq!(
            called(&Pick::default(), reply).await,
            printed("{\"id\":7}\n", &format!("HTTP {status}\n"), code)
        );
    }

    #[tokio::test]
    async fn an_answer_without_a_body_prints_nothing_on_stdout() {
        let reply = Reply {
            status: 204,
            ..ok("")
        };
        // There are no names to look for either.
        for pick in [Pick::default(), fields(&["id"])] {
            assert_eq!(
                called(&pick, reply.clone()).await,
                printed("", "HTTP 204\n", 0)
            );
        }
    }

    #[rstest]
    #[case::followed(200, "https://api.shop.test/v2/7", "https://api.shop.test/v2/7")]
    #[case::not_followed(302, "https://b.test/", "https://b.test/")]
    #[case::with_a_secret(
        302,
        "/start?access_token=abcdefghijklmnop&page=2",
        "/start?access_token=****&page=2"
    )]
    #[case::with_a_session_in_its_path(
        302,
        "/main.do;jsessionid=0A1B2C3D4E5F60718293ABCD",
        "/main.do;jsessionid=****"
    )]
    #[tokio::test]
    async fn where_a_redirect_led_is_on_stderr(
        #[case] status: u16,
        #[case] led_to: &str,
        #[case] shown: &str,
    ) {
        let reply = Reply {
            status,
            led_to: Some(led_to.to_owned()),
            ..ok("[]")
        };
        assert_eq!(
            called(&Pick::default(), reply).await,
            printed(
                "[]\n",
                &format!("HTTP {status}\nThe site redirected the call to {shown}.\n"),
                0
            )
        );
    }

    #[tokio::test]
    async fn what_to_do_about_a_401_is_on_stderr() {
        let reply = Reply {
            status: 401,
            ..ok(r#"{"error":"who are you"}"#)
        };
        let output = called(&fields(&["name"]), reply).await;
        // The refusal is not searched for the names of a good answer.
        assert_eq!(output.stdout, "{\"error\":\"who are you\"}\n");
        assert!(
            output
                .stderr
                .starts_with("HTTP 401\nThe sign-in is missing or has expired. "),
            "{}",
            output.stderr
        );
        assert_eq!(output.code, 1);
    }

    #[tokio::test]
    async fn no_answer_exits_one_and_a_call_that_was_not_sent_exits_two() {
        let nobody = Reply {
            error: Some("the connection was refused".to_owned()),
            unsent: true,
            ..Reply::default()
        };
        assert_eq!(
            called(&Pick::default(), nobody).await,
            printed(
                "",
                "rever api: the request never reached https://api.shop.test: the connection was refused\n",
                2
            )
        );
        let gone = Reply {
            error: Some("it took too long, Bearer abcdefghijklmnop".to_owned()),
            ..Reply::default()
        };
        assert_eq!(
            called(&Pick::default(), gone).await,
            printed("", "rever api: it took too long, Bearer ****\n", 1)
        );
        for (command, flags, said) in [
            (
                "post-api-items",
                &[][..],
                "rever api: writes disabled for this CLI. Set \"writes\": true in the bundle to allow it.\n",
            ),
            (
                "nope",
                &[],
                "rever api: unknown command \"nope\". The bundle has get-api-product-id0 post-api-items.\n",
            ),
            ("get-api-product-id0", &[], "rever api: missing id0\n"),
            (
                "get-api-product-id0",
                &[
                    ("id0".to_owned(), "7".to_owned()),
                    ("limit".to_owned(), "3".to_owned()),
                ],
                "rever api: unknown flag \"limit\". This command takes id0 sig. The --limit of rever goes in front of the command name.\n",
            ),
        ] {
            let fake = Arc::new(Fake::default());
            let runner = Runner::new(fixture(), Credentials::None, fake.clone());
            assert_eq!(
                call(runner, &Pick::default(), command, flags).await,
                printed("", said, 2)
            );
            assert!(fake.sent().is_empty(), "{command}");
        }
    }

    #[tokio::test]
    async fn a_variable_that_is_not_set_is_named_without_an_answer_too() {
        let partly = || Credentials::Partly {
            set: flags(&[("cookie", "sid=given")]),
            missing: flags(&[("authorization", "REVER_API_AUTHORIZATION")]),
        };
        let unset = "REVER_API_AUTHORIZATION is not set, so the call goes without the header authorization.";
        let gone = Reply {
            error: Some("it took too long".to_owned()),
            ..Reply::default()
        };
        let id = [("id0".to_owned(), "7".to_owned())];
        for (reply, given, stderr, code) in [
            (ok(""), &id[..], format!("HTTP 200\n{unset}\n"), 0),
            (
                gone.clone(),
                &id,
                format!("{unset}\nrever api: it took too long\n"),
                1,
            ),
            (gone, &[], "rever api: missing id0\n".to_owned(), 2),
        ] {
            let runner = Runner::new(fixture(), partly(), Arc::new(Fake::answering(reply)));
            assert_eq!(
                call(runner, &Pick::default(), "get-api-product-id0", given).await,
                printed("", &stderr, code)
            );
        }
    }

    #[tokio::test]
    async fn a_long_list_is_filtered_before_it_is_cut() {
        let items: Vec<Value> = (0..4_000)
            .map(|n| json!({ "id": n, "name": format!("Hat {n}"), "note": "x".repeat(40) }))
            .collect();
        let long = ok(&json!({ "items": items }).to_string());
        let picked = Pick {
            fields: vec!["name".to_owned()],
            limit: Some(2),
        };
        assert_eq!(
            called(&picked, long.clone()).await,
            printed(
                "{\"items\":[{\"name\":\"Hat 0\"},{\"name\":\"Hat 1\"}]}\n",
                "HTTP 200\n",
                0
            )
        );
        // A part that is still too long is cut like the whole one.
        for pick in [Pick::default(), fields(&["name", "note"])] {
            let output = called(&pick, long.clone()).await;
            assert_eq!((output.stdout.len(), output.code), (BODY_MAX + 1, 1));
            assert!(
                output
                    .stderr
                    .starts_with("HTTP 200\nThe body was cut at 64 KiB, so it is not whole."),
                "{}",
                output.stderr
            );
        }
    }

    #[tokio::test]
    async fn a_body_is_cut_between_two_characters() {
        let output = called(
            &Pick::default(),
            ok(&format!("x{}", "\u{e9}".repeat(50_000))),
        )
        .await;
        assert_eq!((output.stdout.len(), output.code), (BODY_MAX, 1));
    }

    #[tokio::test]
    async fn a_search_without_hits_is_printed_whole_and_exits_zero() {
        assert_eq!(
            called(&fields(&["name"]), ok(r#"{"total":0,"items":[]}"#)).await,
            printed(
                "{\"total\":0,\"items\":[]}\n",
                "HTTP 200\nNot in this answer: \"name\". The answer has total, items. Its list is empty, so all of it is printed.\n",
                0
            )
        );
    }

    #[tokio::test]
    async fn an_unknown_field_prints_no_body_and_exits_one() {
        assert_eq!(
            called(&fields(&["title"]), ok(r#"{"id":7,"name":"Hat"}"#)).await,
            printed(
                "",
                "HTTP 200\nrever api: unknown field \"title\". The answer has id, name.\n",
                1
            )
        );
    }

    #[rstest]
    #[case::a_name(r#"{"id":9}"#, "The answer has id.")]
    #[case::an_empty_list_too(r#"{"id":9,"warnings":[]}"#, "The answer has id, warnings.")]
    fn a_wrong_field_never_loses_the_answer_of_a_write(#[case] body: &str, #[case] said: &str) {
        let answer = Answer {
            status: 201,
            body: body.to_owned(),
            ..Answer::default()
        };
        assert_eq!(
            shown(answer, &fields(&["orderId"]), CliEffect::Write),
            printed(
                &format!("{body}\n"),
                &format!("HTTP 201\nrever api: unknown field \"orderId\". {said}\n"),
                1
            )
        );
    }

    #[tokio::test]
    async fn a_body_that_is_no_text_is_never_taken_for_a_whole_one() {
        let image = Reply {
            lossy: true,
            ..ok("\u{fffd}PNG")
        };
        assert_eq!(
            called(&Pick::default(), image).await,
            printed(
                "\u{fffd}PNG\n",
                "HTTP 200\nThe body is not UTF-8 text, so some of its bytes were replaced.\n",
                1
            )
        );
        // The character alone says nothing: a site can send it.
        assert_eq!(
            called(&Pick::default(), ok("\"\u{fffd}\"")).await,
            printed("\"\u{fffd}\"\n", "HTTP 200\n", 0)
        );
    }

    #[tokio::test]
    async fn an_answer_that_goes_on_is_never_taken_for_a_whole_one() {
        let stream = Reply {
            cut: true,
            ..ok("data: 1\n\n")
        };
        assert_eq!(
            called(&Pick::default(), stream).await,
            printed(
                "data: 1\n\n",
                "HTTP 200\nThis is the start of the body. It goes on after that.\n",
                1
            )
        );
    }

    #[rstest]
    #[case::a_page(false, "The answer is no JSON", "")]
    #[case::the_start_of_a_long_answer(
        true,
        "The answer was not read to its end",
        "This is the start of the body. It goes on after that.\n"
    )]
    #[tokio::test]
    async fn an_answer_that_cannot_be_filtered_is_printed_with_a_note_and_exits_one(
        #[case] cut: bool,
        #[case] why: &str,
        #[case] more: &str,
    ) {
        let reply = Reply {
            cut,
            ..ok("<p>Hat</p>")
        };
        assert_eq!(
            called(&fields(&["name"]), reply).await,
            printed(
                "<p>Hat</p>\n",
                &format!("HTTP 200\n{why}, so --fields and --limit left it as it is.\n{more}"),
                1
            )
        );
    }

    #[tokio::test]
    async fn secrets_are_masked_on_both_outputs() {
        let reply = ok(r#"{"Bearer abcdefghijklmnop":1,"note":"Bearer abcdefghijklmnop"}"#);
        let shown = called(&Pick::default(), reply.clone()).await;
        let refused = called(&fields(&["nope"]), reply).await;
        for text in [shown.stdout, refused.stderr] {
            assert!(
                text.contains("Bearer ****") && !text.contains("abcdefghijklmnop"),
                "{text}"
            );
        }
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
    fn a_folder_is_read_by_the_api_json_in_it() {
        let scratch = Scratch::new("open-folder");
        fs::write(scratch.path().join("api.json"), crate::test_support::BUNDLE).expect("writes");
        let opened = open(scratch.path()).expect("opens");
        assert_eq!(opened.bundle, fixture());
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
        fn a_command_the_bundle_does_not_have_exits_two() {
            let output = list(&fixture(), Some("nope"));
            assert_eq!(
                (output.code, output.stdout.contains("Unknown action: nope"),),
                (2, true)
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
                .map(|path| {
                    let name = format!("get-{}", path.replace('/', "-"));
                    endpoint(&name, "GET", &format!("/{path}"))
                })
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

        /// `text` in a file of `scratch` named `name`.
        fn written(scratch: &Scratch, name: &str, text: &str) -> PathBuf {
            let path = scratch.path().join(name);
            fs::write(&path, text).expect("writes the file");
            path
        }

        #[rstest]
        #[case::a_call_is_not_in_the_file(&["items", "orders"], 1, "Calls that are not in the file: 1\n  GET /orders  get-orders  (last status 200)\n")]
        #[case::one_is_not_sure(&["items", "users/export"], 0, "Not sure: 1\n  GET /users/export  ")]
        #[case::every_call_is_in_it(&["items"], 0, "1 of 1 call(s) of the export are in the file.\n")]
        fn an_openapi_file_in_any_place_shows_the_calls_that_are_not_in_it(
            #[case] calls: &[&str],
            #[case] code: i32,
            #[case] said: &str,
        ) {
            let scratch = Scratch::new("cli-diff-openapi");
            let folder = exported(&scratch, "one", calls);
            let text = r#"{ "openapi": "3.0.3", "paths": { "/items": { "get": {} }, "/users/{id}": { "get": {} } } }"#;
            // The name of a file does not say what is in it, and some start with a mark.
            for (name, text) in [
                ("api.yaml", text.to_owned()),
                ("b.json", format!("\u{feff}{text}")),
            ] {
                let file = written(&scratch, name, &text);
                let output = diff(&file, &folder);
                assert_eq!((output.code, output.stderr.as_str()), (code, ""));
                assert!(output.stdout.starts_with(said), "{}", output.stdout);
                assert_eq!(output, diff(&folder.join("api.json"), &file));
            }
        }

        #[rstest]
        #[case::yaml_by_its_name(
            "a.yml",
            "info: {}\n",
            "it is YAML. rever api diff reads an OpenAPI file as JSON only, so convert it to JSON first."
        )]
        #[case::yaml_by_its_first_key(
            "a.txt",
            "# The API\nopenapi: 3.1.0\npaths: {}\n",
            "it is YAML. rever api diff reads an OpenAPI file as JSON only, so convert it to JSON first."
        )]
        #[case::no_paths(
            "a.json",
            r#"{ "swagger": "2.0" }"#,
            "it has no \"paths\", so there is nothing to compare."
        )]
        #[case::another_file("a.json", "{ \"openapi\": \"3.1.0\" ]", "not an API bundle: ")]
        #[case::no_openapi_file("a.json", "{}", "not an API bundle: missing field ")]
        fn a_file_that_cannot_be_compared_exits_two_and_is_named(
            #[case] name: &str,
            #[case] text: &str,
            #[case] why: &str,
        ) {
            let scratch = Scratch::new("cli-diff-refused");
            let folder = exported(&scratch, "one", &["items"]);
            let file = written(&scratch, name, text);
            for output in [diff(&file, &folder), diff(&folder, &file)] {
                assert_eq!((output.code, output.stdout.as_str()), (2, ""));
                let said = format!("rever api: {}: {why}", file.display());
                assert!(output.stderr.starts_with(&said), "{}", output.stderr);
            }
        }

        #[test]
        fn an_openapi_file_needs_an_export_beside_it() {
            let scratch = Scratch::new("cli-diff-two-files");
            let file = written(&scratch, "a.json", r#"{ "openapi": "3.1.0", "paths": {} }"#);
            // A word of a broken export goes on one line too.
            let broken = "{ \"version\": 1, \"kind\": \"rever-api\", \"auth\": { \"mode\": \"\\u001b[2J\" } }";
            for export in [file.clone(), written(&scratch, "b.json", broken)] {
                let output = diff(&file, &export);
                assert_eq!((output.code, output.stdout.as_str()), (2, ""));
                let said = format!("rever api: {}: not an API bundle: ", export.display());
                assert!(output.stderr.starts_with(&said), "{}", output.stderr);
                assert!(!output.stderr.contains('\u{1b}'), "{:?}", output.stderr);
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
        fn an_origin_the_capture_lacks_exits_two_and_names_the_file() {
            let scratch = Scratch::new("cli-export-origin");
            let input = token_har(scratch.path());
            let output = exported(&input, &scratch.path().join("out"), Some("https://b.test"));
            assert_eq!(
                (output.code, output.stdout.as_str(), output.stderr.as_str()),
                (
                    2,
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
        fn a_file_that_is_not_a_capture_exits_two() {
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
                (2, true)
            );
        }
    }
}
