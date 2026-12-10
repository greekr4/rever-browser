//! `rever mcp serve` and `rever api call`: the two ways a person or an agent runs a
//! bundle. Both read the bundle once, with the sign-in it names, and send through
//! the verified transport.

use std::ffi::OsString;
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rever_cli_spec::cli_spec::Record;
use rmcp::transport::stdio;

use crate::bundle::{ApiBundle, LoadError};
use crate::call::{Credentials, Runner};
use crate::mcp::{self, ApiServer};
use crate::send::Verified;

const USAGE: &str = "usage:
  rever mcp serve <api.json>
    Serve the endpoints of an API bundle as MCP tools over stdin and stdout.
  rever api call <api.json> <command> [--flag value ...]
    Run one command of an API bundle and print the answer.";

/// What `rever` was asked to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `rever mcp serve <api.json>`
    Serve { bundle: PathBuf },
    /// `rever api call <api.json> <command> [--flag value ...]`
    Call {
        bundle: PathBuf,
        command: String,
        flags: Vec<(String, String)>,
    },
}

impl Command {
    /// The command in `words`, the arguments after `rever`. `Ok(None)` when they
    /// are none of the two, so the app starts. `Err` is the usage to print.
    pub fn parse(words: &[&str]) -> Result<Option<Self>, String> {
        match words {
            ["mcp", "serve", bundle] => Ok(Some(Self::Serve {
                bundle: bundle.into(),
            })),
            ["mcp", ..] => Err(USAGE.to_owned()),
            ["api", "call", rest @ ..] => call_command(rest).map(Some),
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

/// What one `rever api call` printed and how it ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
}

/// Runs `rever mcp …` and `rever api …` and answers their exit code. `None` when
/// the arguments are none of them, so the app starts as usual. `version` is the
/// version of the rever binary, which the MCP server names itself with.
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
        Command::Serve { bundle } => serve(&runtime, &bundle, version),
        Command::Call {
            bundle,
            command,
            flags,
        } => {
            let runner = match open(&bundle) {
                Ok((bundle, credentials)) => Runner::new(bundle, credentials, Arc::new(Verified)),
                Err(error) => return print(failed(format!("rever api: {error}"))),
            };
            print(runtime.block_on(call(runner, &command, &flags)))
        }
    }
}

/// `rever mcp serve`: the server runs under an MCP client, which talks to it over
/// stdin and stdout until it closes them.
fn serve(runtime: &tokio::runtime::Runtime, bundle: &Path, version: &str) -> i32 {
    // A terminal on stdin means no client started the server. It would then wait
    // for a first line forever.
    if std::io::stdin().is_terminal() {
        return print(Output {
            stderr: format!(
                "rever mcp serve runs under an MCP client, which talks to it over stdin and stdout.\n{USAGE}\n"
            ),
            code: 2,
            ..Output::default()
        });
    }
    let (bundle, credentials) = match open(bundle) {
        Ok(opened) => opened,
        Err(error) => return print(failed(format!("rever mcp: {error}"))),
    };
    let server = ApiServer::new(bundle, credentials, Arc::new(Verified)).with_version(version);
    match runtime.block_on(mcp::serve(server, stdio())) {
        Ok(_) => 0,
        Err(error) if error.closed_before_start() => 0,
        Err(error) => print(failed(format!("rever mcp: {error}"))),
    }
}

/// The bundle file at `path` and the sign-in it names. A sign-in file is named
/// relative to the bundle, so it sits in its folder.
pub(crate) fn open(path: &Path) -> Result<(ApiBundle, Credentials), LoadError> {
    let bundle = ApiBundle::load(path)?;
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let credentials =
        Credentials::load(&bundle.auth, dir, |variable| std::env::var(variable).ok())?;
    Ok((bundle, credentials))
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
    use rstest::rstest;

    use super::*;
    use crate::test_support::{Fake, bundle as fixture, ok};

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
            assert_eq!(Command::parse(&["mcpp", "serve", "api.json"]), Ok(None));
        }

        #[test]
        fn serve_takes_one_bundle() {
            assert_eq!(
                Command::parse(&["mcp", "serve", "api.json"]),
                Ok(Some(Command::Serve {
                    bundle: "api.json".into()
                }))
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
        #[case::mcp_alone(&["mcp"][..])]
        #[case::serve_without_a_bundle(&["mcp", "serve"][..])]
        #[case::serve_with_more(&["mcp", "serve", "a.json", "b.json"][..])]
        #[case::another_mcp_word(&["mcp", "stop"][..])]
        #[case::api_alone(&["api"][..])]
        #[case::call_without_a_command(&["api", "call", "api.json"][..])]
        #[case::a_flag_without_a_value(&["api", "call", "api.json", "c", "--id0"][..])]
        #[case::a_bare_word(&["api", "call", "api.json", "c", "id0", "7"][..])]
        #[case::an_empty_flag(&["api", "call", "api.json", "c", "--=7"][..])]
        fn a_wrong_subcommand_is_a_usage_error(#[case] words: &[&str]) {
            assert_eq!(Command::parse(words).expect_err("the usage"), USAGE);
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

    #[test]
    fn a_bundle_that_is_not_there_is_named() {
        let error = open(Path::new("/no/such/api.json")).expect_err("no file");
        assert_eq!(error.path, PathBuf::from("/no/such/api.json"));
    }
}
