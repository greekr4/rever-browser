//! `scan-bench export`: prove that what a scan found can be used. The scan result of
//! a copy (the site file the Client shelf keeps, or a HAR capture) becomes the CLI
//! client and the MCP server through `rever api export`. Every endpoint of the
//! answer key is then called through both runners, the sign-ins first, and what came
//! back is checked against the key and against what the copy says it received.
//!
//! The check reads two shapes of answer key. The one of the old harness gives an
//! `id`, a `how` and the `hits` log per endpoint. The one of
//! `test-fixtures/api-scan-sites` gives `accounts`, and per endpoint its `params`,
//! its `body` fields, its `auth` role and whether it is `danger`. Either may add what
//! a call needs: an `example` value per flag, the `status` the copy answers and the
//! top-level `keys` of the answer.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::Server;
use crate::mcp_client::{Called, Client, Tool};

pub const USAGE: &str = "usage: scan-bench export <run folder> [--capture <site.json | capture.har>] \
                         [--key <key.json>] [--hits <file>] [--server <command>] [--app PATH] [--out <dir>]";

/// The path where every copy of `scan-sites` answers a sign in with a user and a
/// password (`scan-sites/src/truth.rs`).
const LOGIN: &str = "/api/auth/login";
/// The path that brings a copy's data back and empties its hit log.
const RESET: &str = "/__reset";

/// The answer key of a copy as the export check reads it. Whatever else a key holds
/// is left alone.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Key {
    pub url: String,
    /// The command that serves the copy, as the key of the old harness gives it.
    #[serde(default)]
    pub server: Option<String>,
    /// The copy's hit log.
    #[serde(default)]
    pub hits: Option<String>,
    #[serde(default)]
    pub accounts: Vec<Account>,
    #[serde(default)]
    pub sign_ins: Vec<SignIn>,
    /// The values of the environment variables the export names for a sign-in that
    /// is the same for everyone, such as a key the page holds. They reach every call.
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    pub endpoints: Vec<Endpoint>,
}

/// An account of a copy: it signs in at [`LOGIN`] and the bearer token of its answer
/// names it as the caller of a call.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub user: String,
    pub password: String,
    pub role: String,
}

/// How a client signs in for a role: one call with the values of its flags. The
/// runner keeps the token of its answer for the calls behind the sign-in.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SignIn {
    pub role: String,
    /// The id of the endpoint that signs in.
    pub call: String,
    /// The values of the call's flags.
    #[serde(default)]
    pub values: BTreeMap<String, Value>,
}

/// One endpoint of the key.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Endpoint {
    /// `METHOD path` when the key gives none.
    #[serde(default)]
    pub id: Option<String>,
    pub method: String,
    /// The path as the copy serves it: `/api/products/{sku}`.
    pub path: String,
    /// `none`, or the role a call needs.
    #[serde(default)]
    pub auth: String,
    /// A value by flag name: of a path placeholder, of a query field and of a body
    /// field. A placeholder the key leaves open takes its value from an earlier
    /// answer that holds a field of that name.
    #[serde(default)]
    pub example: BTreeMap<String, Value>,
    /// The status the copy answers. Any success when left out.
    #[serde(default)]
    pub status: Option<u16>,
    /// Top-level keys the answer has to have.
    #[serde(default)]
    pub keys: Vec<String>,
    /// A call that changes what the copy holds, so it goes last.
    #[serde(default)]
    pub danger: bool,
}

impl Endpoint {
    /// The id of the endpoint.
    pub fn id(&self) -> &str {
        self.id.as_deref().unwrap_or_default()
    }

    /// The role a call needs, or `None` for one behind no sign-in.
    fn role(&self) -> Option<&str> {
        match self.auth.as_str() {
            "" | "none" => None,
            role => Some(role),
        }
    }
}

impl Key {
    /// The key in `text`, which was read from `path`. An endpoint without an id is
    /// named `METHOD path`. The accounts become sign-ins, one per role.
    pub fn load(text: &str, path: &Path) -> Result<Self, String> {
        let mut key: Self = serde_json::from_str(text)
            .map_err(|error| format!("{}: the key is not readable: {error}", path.display()))?;
        if !crate::truth::on_this_machine(&key.url) {
            return Err(format!(
                "{}: the key names {}, which is not on this machine. The check signs in and sends every call of the key with writes on, so it only runs against 127.0.0.1 or localhost",
                path.display(),
                key.url
            ));
        }
        for endpoint in &mut key.endpoints {
            endpoint
                .id
                .get_or_insert_with(|| format!("{} {}", endpoint.method, endpoint.path));
        }
        if key.sign_ins.is_empty() {
            // The endpoint that signs in may carry an id of its own.
            let login = key
                .endpoints
                .iter()
                .find(|endpoint| {
                    endpoint.method.eq_ignore_ascii_case("POST") && endpoint.path == LOGIN
                })
                .map_or_else(
                    || format!("POST {LOGIN}"),
                    |endpoint| endpoint.id().to_owned(),
                );
            key.sign_ins = key
                .accounts
                .iter()
                .map(|account| SignIn {
                    role: account.role.clone(),
                    call: login.clone(),
                    values: [
                        ("user".to_owned(), Value::String(account.user.clone())),
                        (
                            "password".to_owned(),
                            Value::String(account.password.clone()),
                        ),
                    ]
                    .into_iter()
                    .collect(),
                })
                .collect();
        }
        // The role `user` of a call means any signed-in account. A key whose
        // accounts are an admin and an editor has none of that role, so the first
        // account signs in for the call.
        if let Some(first) = key
            .sign_ins
            .first()
            .filter(|_| key.sign_ins.iter().all(|sign_in| sign_in.role != "user"))
        {
            let any = first.role.clone();
            for endpoint in &mut key.endpoints {
                if endpoint.auth == "user" {
                    endpoint.auth = any.clone();
                }
            }
        }
        for (at, endpoint) in key.endpoints.iter().enumerate() {
            let twice = key.endpoints[..at]
                .iter()
                .any(|other| other.id == endpoint.id);
            if twice {
                return Err(format!(
                    "{}: the endpoint {} is listed twice",
                    path.display(),
                    endpoint.id()
                ));
            }
        }
        if let Some(sign_in) = key
            .sign_ins
            .iter()
            .find(|sign_in| key.endpoint(&sign_in.call).is_none())
        {
            return Err(format!(
                "{}: the sign-in for the role {} calls {}, which is not an endpoint of the key",
                path.display(),
                sign_in.role,
                sign_in.call
            ));
        }
        Ok(key)
    }

    /// The endpoint whose id is `id`.
    fn endpoint(&self, id: &str) -> Option<&Endpoint> {
        self.endpoints.iter().find(|endpoint| endpoint.id() == id)
    }

    /// The account that signs in for `role`, as the hit log of a copy names the caller.
    fn account_of(&self, role: Option<&str>) -> Option<String> {
        let role = role?;
        self.accounts
            .iter()
            .find(|account| account.role == role)
            .map(|account| account.user.clone())
    }

    /// Whether `endpoint` is what a sign-in calls.
    fn signs_in(&self, endpoint: &Endpoint) -> bool {
        self.sign_ins
            .iter()
            .any(|sign_in| sign_in.call == endpoint.id())
    }

    /// The endpoints in the order a client calls them: what the sign-ins call first,
    /// then the rest as the key lists them, the ones that change the copy last.
    pub fn ordered(&self) -> Vec<&Endpoint> {
        self.endpoints
            .iter()
            .filter(|endpoint| self.signs_in(endpoint))
            .chain(
                self.endpoints
                    .iter()
                    .filter(|endpoint| !self.signs_in(endpoint) && !endpoint.danger),
            )
            .chain(
                self.endpoints
                    .iter()
                    .filter(|endpoint| !self.signs_in(endpoint) && endpoint.danger),
            )
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The run folder of the copy's scan, `<time>-<site>`.
    pub run: PathBuf,
    /// The scan result: a HAR capture, or the site file the Client shelf kept.
    pub capture: PathBuf,
    /// The answer key with the call of every endpoint.
    pub key: PathBuf,
    /// The copy's hit log, when the key does not name it.
    pub hits: Option<PathBuf>,
    /// The command that serves the copy, when the key does not give it and nothing
    /// listens on its port.
    pub server: Option<String>,
    /// The rever that exports the capture and runs the bundle.
    pub app: PathBuf,
    /// Where the export and its score are written.
    pub out: PathBuf,
}

/// The next argument, or why there is none.
fn next<'a>(rest: &mut std::slice::Iter<'a, String>, flag: &str) -> Result<&'a str, String> {
    rest.next()
        .map(String::as_str)
        .ok_or_else(|| format!("{USAGE}: {flag} needs a value"))
}

/// The arguments of `scan-bench export`, the word `export` left out. What is not
/// named comes from the run folder: its `capture.har`, else the one site file of its
/// `shelf` folder, its `key.json` and a folder `export` in it. The hit log is the one
/// the key names, beside the key ([`hit_log`]).
pub fn options(args: &[String]) -> Result<Options, String> {
    let mut run: Option<PathBuf> = None;
    let mut capture: Option<PathBuf> = None;
    let mut key: Option<PathBuf> = None;
    let mut hits: Option<PathBuf> = None;
    let mut server: Option<String> = None;
    let mut out: Option<PathBuf> = None;
    let mut app = PathBuf::from("target/debug/rever");
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--capture" => capture = Some(PathBuf::from(next(&mut rest, flag)?)),
            "--key" => key = Some(PathBuf::from(next(&mut rest, flag)?)),
            "--hits" => hits = Some(PathBuf::from(next(&mut rest, flag)?)),
            "--server" => server = Some(next(&mut rest, flag)?.to_owned()),
            "--app" => app = PathBuf::from(next(&mut rest, flag)?),
            "--out" => out = Some(PathBuf::from(next(&mut rest, flag)?)),
            other if other.starts_with("--") => {
                return Err(format!("{USAGE}: unknown argument {other}"));
            }
            other => run = Some(PathBuf::from(other)),
        }
    }
    let run = run.ok_or(USAGE.to_owned())?;
    let capture = capture
        .or_else(|| existing(&run, "capture.har"))
        .or_else(|| site_file_of(&run.join("shelf")))
        .ok_or_else(|| {
            format!(
                "{USAGE}: no capture.har and no shelf folder with one site in {}. Name the capture with --capture.",
                run.display()
            )
        })?;
    Ok(Options {
        capture,
        key: key.unwrap_or_else(|| run.join("key.json")),
        hits,
        server,
        app,
        out: out.unwrap_or_else(|| run.join("export")),
        run,
    })
}

/// `run/name` when it is a file.
fn existing(run: &Path, name: &str) -> Option<PathBuf> {
    let path = run.join(name);
    path.is_file().then_some(path)
}

/// The one site file of the Client shelf in `dir`. `None` when it holds another number of them.
fn site_file_of(dir: &Path) -> Option<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    match files.len() {
        1 => files.pop(),
        _ => None,
    }
}

/// Exports the scan result, calls the copy through both runners and writes the score
/// down. `Err` when the check could not run, or when an endpoint did not pass.
pub fn run(options: &Options, _root: &Path) -> Result<(), String> {
    let text = fs::read_to_string(&options.key)
        .map_err(|error| format!("{}: {error}", options.key.display()))?;
    let key = Key::load(&text, &options.key)?;
    // A key starts its copy in the key's own folder, where it names its hit log.
    let beside_the_key = options
        .key
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // The check holds the copy of the run from its first call to its last. A scan
    // that wants the copy waits for the check, as the check waits for a scan that
    // has it.
    let _copy = hold_copy(&crate::apiscan::e2e_root(), &options.run, COPY_WAIT_MAX)?;
    let copy = copy_to_use(crate::truth::host_port(&key.url).is_some_and(crate::listening));
    // A copy the check starts writes its hit log into the output folder, never into
    // the key's folder.
    fs::create_dir_all(&options.out)
        .map_err(|error| format!("{}: {error}", options.out.display()))?;
    let started_hits = options.out.join("hits.log");
    let server = Server::start(
        &key.url,
        options.server.as_deref().or(key.server.as_deref()),
        beside_the_key,
        Some(&started_hits),
    )?;
    let hits = if server.started() {
        Some(started_hits)
    } else {
        hit_log(options, &key)
    };
    let scored = score(options, &key, copy == Copy::Start, hits);
    server.stop();
    let score = scored?;
    let path = options.out.join("export-score.json");
    fs::write(
        &path,
        serde_json::to_string_pretty(&score).unwrap_or_default(),
    )
    .map_err(|error| format!("{}: {error}", path.display()))?;
    println!("{}\n{}", score.summary(), score.lines());
    // A run of the program gets the two numbers on its scoreboard line. A capture
    // that is no run of the program has none to write.
    if let Err(error) = record(&options.run, &score) {
        println!("The scoreboard was not written: {error}.");
    }
    if score.cli.ok == score.cli.total && score.mcp.ok == score.mcp.total {
        Ok(())
    } else {
        Err(format!(
            "the reasons are in the table above and in {}",
            path.display()
        ))
    }
}

/// Puts the two numbers on the scoreboard line of the run, when the run folder is
/// one of the program's.
fn record(run: &Path, score: &Score) -> Result<(), String> {
    let not_a_run = || format!("{} is not a run folder of the program", run.display());
    let name = run
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(not_a_run)?;
    let e2e = run
        .parent()
        .filter(|parent| parent.file_name().is_some_and(|name| name == "runs"))
        .and_then(Path::parent)
        .ok_or_else(not_a_run)?;
    let of = |count: Count| format!("{}/{}", count.ok, count.total);
    crate::apiscan::record_export(e2e, name, Some(&of(score.cli)), Some(&of(score.mcp)))
}

/// What the check does about the copy before it calls anything. A scan of the copy
/// holds its lock, and the check takes the same lock first, so no scan uses it now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Copy {
    /// Nothing listens: the check starts the copy and starts it clean.
    Start,
    /// The copy stands there, as the server of the old harness does. It is used as it
    /// is and not reset.
    Use,
}

/// What to do about the copy: a port nobody listens on is the check's to start, and a
/// copy that stands there is used as it is.
fn copy_to_use(listening: bool) -> Copy {
    if listening { Copy::Use } else { Copy::Start }
}

/// How long the check waits for a scan that uses the copy.
const COPY_WAIT_MAX: Duration = Duration::from_secs(20 * 60);

/// The copy's name: what follows the time stamp in the name of its run folder, as
/// `shop` in `20261212-001924-shop`. A run without one keeps its whole name.
fn site_of(run: &Path) -> String {
    let name = run.file_name().map_or_else(
        || run.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    let bytes = name.as_bytes();
    let digits = |from: usize, to: usize| bytes[from..to].iter().all(u8::is_ascii_digit);
    let stamped =
        bytes.len() > 16 && digits(0, 8) && bytes[8] == b'-' && digits(9, 15) && bytes[15] == b'-';
    match stamped {
        true => name[16..].to_owned(),
        false => name,
    }
}

/// Takes the copy of `run` under `e2e` for the check, waiting up to `wait` for a
/// run that holds it.
fn hold_copy(e2e: &Path, run: &Path, wait: Duration) -> Result<crate::apiscan::CopyLock, String> {
    crate::apiscan::CopyLock::hold_copy(e2e, &site_of(run), wait)
}

/// How many endpoints of the key passed, of how many.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Count {
    pub ok: usize,
    pub total: usize,
}

impl Count {
    fn passed(&mut self, passed: bool) {
        self.total += 1;
        self.ok += usize::from(passed);
    }
}

/// What one endpoint of the key came to. No reason means it passed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EndpointScore {
    pub id: String,
    pub method: String,
    pub path: String,
    /// The command of the export, or `-` when none of it is this endpoint.
    pub command: String,
    pub cli: Vec<String>,
    pub mcp: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Runner {
    Cli,
    Mcp,
}

/// The whole check of one run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Score {
    /// The name of the run folder.
    pub run: String,
    pub capture: String,
    pub cli: Count,
    pub mcp: Count,
    /// How many tools the MCP server lists.
    pub tools: usize,
    pub endpoints: Vec<EndpointScore>,
}

impl Score {
    /// The outcome of `endpoint` through `runner`. Its line is made the first time.
    fn push(&mut self, endpoint: &Endpoint, outcome: &Outcome, runner: Runner) {
        if !self.endpoints.iter().any(|line| line.id == endpoint.id()) {
            self.endpoints.push(EndpointScore {
                id: endpoint.id().to_owned(),
                method: endpoint.method.clone(),
                path: endpoint.path.clone(),
                command: outcome.command.clone(),
                cli: Vec::new(),
                mcp: Vec::new(),
            });
        }
        let line = self
            .endpoints
            .iter_mut()
            .find(|line| line.id == endpoint.id())
            .expect("the line was just made");
        let count = match runner {
            Runner::Cli => &mut self.cli,
            Runner::Mcp => &mut self.mcp,
        };
        let reasons = match runner {
            Runner::Cli => &mut line.cli,
            Runner::Mcp => &mut line.mcp,
        };
        *reasons = outcome.reasons.clone();
        count.passed(reasons.is_empty());
    }

    /// `cli OK/TOTAL` and `mcp OK/TOTAL`, the two lines `scan-bench export-score` takes.
    pub fn lines(&self) -> String {
        format!(
            "cli {}/{}\nmcp {}/{}",
            self.cli.ok, self.cli.total, self.mcp.ok, self.mcp.total
        )
    }

    /// The table a person reads: every endpoint, its command and its reasons.
    pub fn summary(&self) -> String {
        let mut text = format!(
            "== export of {}  capture {} ==  tools {}",
            self.run, self.capture, self.tools,
        );
        for line in &self.endpoints {
            text.push_str(&format!(
                "\n  {} {} {}  [{}]  cli {}  mcp {}",
                line.id,
                line.method,
                line.path,
                line.command,
                verdict(&line.cli),
                verdict(&line.mcp),
            ));
        }
        text
    }

    /// Every failure with its endpoint and runner.
    #[cfg(test)]
    pub fn failures(&self) -> Vec<String> {
        self.endpoints
            .iter()
            .flat_map(|line| {
                [("cli", &line.cli), ("mcp", &line.mcp)]
                    .into_iter()
                    .flat_map(move |(runner, reasons)| {
                        reasons
                            .iter()
                            .map(move |reason| format!("{} {runner}: {reason}", line.id))
                    })
            })
            .collect()
    }
}

fn verdict(reasons: &[String]) -> String {
    if reasons.is_empty() {
        "ok".to_owned()
    } else {
        reasons.join(". ")
    }
}

/// The copy's hit log: the one named with `--hits`, else the one the key names beside
/// itself, else `hits.log` in the run folder. `None` when the copy logs nothing.
fn hit_log(options: &Options, key: &Key) -> Option<PathBuf> {
    let beside_the_key = || {
        let folder = options
            .key
            .parent()
            .filter(|folder| !folder.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        key.hits.as_ref().map(|hits| folder.join(hits))
    };
    options
        .hits
        .clone()
        .or_else(beside_the_key)
        .or_else(|| existing(&options.run, "hits.log"))
}

/// Exports the capture and calls every endpoint of the key through both runners.
fn score(
    options: &Options,
    key: &Key,
    started: bool,
    hit_log: Option<PathBuf>,
) -> Result<Score, String> {
    fs::create_dir_all(&options.out)
        .map_err(|error| format!("{}: {error}", options.out.display()))?;
    let exported = export(options)?;
    let api_json = exported.join("api.json");
    // Writes are off in a fresh export. The README's own step turns them on.
    turn_writes_on(&api_json)?;
    let bundle = Bundle::load(&api_json)?;
    // Each role that signs in gets a folder of its own: a runner keeps the token of
    // a sign-in beside the bundle.
    let folders = Folders::for_roles(
        &exported,
        key.sign_ins.iter().map(|sign_in| sign_in.role.clone()),
    )?;
    let callers = Callers {
        app: &options.app,
        folders,
        environment: key.environment.clone(),
        hit_log: hit_log.as_deref(),
        data_dir: options.out.join("runner-data"),
    };
    fs::create_dir_all(&callers.data_dir)
        .map_err(|error| format!("{}: {error}", callers.data_dir.display()))?;
    // A copy the check started begins clean before each runner, since the calls
    // of one change what the next meets. One that stood there is used as it is:
    // it may be another scan's.
    let start_clean = || {
        if started {
            reset(&key.url);
        }
    };
    let mut score = Score {
        run: options.run.file_name().map_or_else(
            || options.run.display().to_string(),
            |name| name.to_string_lossy().into_owned(),
        ),
        capture: options.capture.display().to_string(),
        ..Score::default()
    };

    // The command line first. Every call is a new run that reads what was kept.
    start_clean();
    let outcomes = pass(
        &mut |_endpoint: &Endpoint, role: Option<&str>, plan| Ok(callers.command_line(role, plan)),
        &mut Session::new(key, &bundle),
    )?;
    for endpoint in key.ordered() {
        if let Some(outcome) = outcomes.get(endpoint.id()) {
            score.push(endpoint, outcome, Runner::Cli);
        }
    }

    // Then the server. It keeps a sign-in in memory and reads what was kept when it
    // starts, so a bundle of its own gets a server of its own.
    let mut servers: Vec<Served> = Vec::new();
    start_clean();
    let outcomes = pass(
        &mut |endpoint: &Endpoint, role: Option<&str>, plan| {
            let _ = endpoint;
            let (replied, tools) = callers.mcp(&mut servers, role, plan)?;
            score.tools = tools;
            Ok(replied)
        },
        &mut Session::new(key, &bundle),
    )?;
    for endpoint in key.ordered() {
        if let Some(outcome) = outcomes.get(endpoint.id()) {
            score.push(endpoint, outcome, Runner::Mcp);
        }
    }
    // No runner opened a window, and each was given a data folder of this run alone.
    let _ = fs::remove_dir_all(&callers.data_dir);
    Ok(score)
}

/// The export folder, and a copy of it for each role that signs in. A runner keeps
/// the token of a sign-in beside the bundle, so each role has a bundle of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Folders {
    exported: PathBuf,
    roles: BTreeMap<String, PathBuf>,
}

impl Folders {
    /// The exported folder, copied for each of `roles` before any sign-in is made.
    fn for_roles(exported: &Path, roles: impl Iterator<Item = String>) -> Result<Self, String> {
        let name = exported
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("export");
        let mut folders = Self {
            exported: exported.to_path_buf(),
            roles: BTreeMap::new(),
        };
        for role in roles {
            if folders.roles.contains_key(&role) {
                continue;
            }
            let copy = exported.with_file_name(format!("{name}-{role}"));
            copy_export(exported, &copy)?;
            folders.roles.insert(role, copy);
        }
        Ok(folders)
    }

    /// The bundle a call of `role` runs with: the one of its own folder, or the one
    /// that was exported.
    fn api_json(&self, role: Option<&str>) -> PathBuf {
        role.and_then(|role| self.roles.get(role))
            .unwrap_or(&self.exported)
            .join("api.json")
    }
}

/// Copies the files of the export in `from` to `to`. What a runner kept in `from`
/// stays there.
fn copy_export(from: &Path, to: &Path) -> Result<(), String> {
    fs::create_dir_all(to).map_err(|error| format!("{}: {error}", to.display()))?;
    for name in ["api.json", "api.curl.sh", "mcp.json", "README.md"] {
        let text = fs::read_to_string(from.join(name))
            .map_err(|error| format!("{}: {error}", from.join(name).display()))?;
        fs::write(to.join(name), text)
            .map_err(|error| format!("{}: {error}", to.join(name).display()))?;
    }
    Ok(())
}

/// What one pass learned from its calls.
struct Session<'a> {
    key: &'a Key,
    bundle: &'a Bundle,
    /// Per role, why its sign-in did not pass.
    failed: BTreeMap<String, Vec<String>>,
    /// The JSON of every answer so far.
    answers: Vec<Value>,
}

impl<'a> Session<'a> {
    fn new(key: &'a Key, bundle: &'a Bundle) -> Self {
        Self {
            key,
            bundle,
            failed: BTreeMap::new(),
            answers: Vec::new(),
        }
    }

    /// What the sign-in `sign_in` came to.
    fn learned(&mut self, sign_in: &SignIn, outcome: &Outcome) {
        if let Some(body) = outcome.answer.json() {
            self.answers.push(body.clone());
        }
        if !outcome.reasons.is_empty() {
            self.failed
                .insert(sign_in.role.clone(), outcome.reasons.clone());
        }
    }

    /// What is wrong before a call that needs `role` is made: a sign-in that did
    /// not pass.
    fn problems(&self, role: Option<&str>) -> Vec<String> {
        let Some(role) = role else {
            return Vec::new();
        };
        let Some(reasons) = self.failed.get(role) else {
            return Vec::new();
        };
        vec![format!(
            "the sign-in for the role {role} did not pass: {}",
            reasons.join(". ")
        )]
    }

    /// The first value of a field named `name` in an earlier answer.
    fn chained(&self, name: &str) -> Option<String> {
        self.answers.iter().find_map(|answer| field(answer, name))
    }
}

/// Calls every endpoint of the key through `call`: what the sign-ins call first,
/// each in the folder of its role, then the rest as the key lists them. `call`
/// gets the role a call needs its bundle for. Answers by endpoint id.
fn pass(
    call: &mut impl FnMut(&Endpoint, Option<&str>, Plan) -> Result<Replied, String>,
    session: &mut Session<'_>,
) -> Result<BTreeMap<String, Outcome>, String> {
    let key = session.key;
    let mut outcomes: BTreeMap<String, Outcome> = BTreeMap::new();
    for sign_in in &key.sign_ins {
        let endpoint = key
            .endpoint(&sign_in.call)
            .expect("load saw that every sign-in calls an endpoint");
        let plan = match Plan::of(session, endpoint, &sign_in.values) {
            Ok(plan) => plan,
            Err((command, reason)) => {
                outcomes
                    .entry(endpoint.id().to_owned())
                    .or_insert_with(|| Outcome::refused(command, reason));
                continue;
            }
        };
        let replied = call(endpoint, Some(&sign_in.role), plan.clone())?;
        let outcome = Outcome::checked(&plan, endpoint, key.account_of(endpoint.role()), replied);
        session.learned(sign_in, &outcome);
        outcomes.entry(endpoint.id().to_owned()).or_insert(outcome);
    }
    for endpoint in key.ordered() {
        if outcomes.contains_key(endpoint.id()) {
            continue;
        }
        let plan = match Plan::of(session, endpoint, &endpoint.example) {
            Ok(plan) => plan,
            Err((command, reason)) => {
                outcomes.insert(endpoint.id().to_owned(), Outcome::refused(command, reason));
                continue;
            }
        };
        let mut reasons = session.problems(endpoint.role());
        let replied = call(endpoint, endpoint.role(), plan.clone())?;
        let mut outcome =
            Outcome::checked(&plan, endpoint, key.account_of(endpoint.role()), replied);
        // A 404 may answer an id of the key that an earlier run of the copy made.
        // The latest answer that holds such an id is tried once.
        if outcome.answer.status == Some(404)
            && let Some(values) = find(session.bundle, endpoint)
                .ok()
                .and_then(|command| revived(command, endpoint, &session.answers))
            && let Ok(again) = Plan::of(session, endpoint, &values)
        {
            let replied = call(endpoint, endpoint.role(), again.clone())?;
            outcome = Outcome::checked(&again, endpoint, key.account_of(endpoint.role()), replied);
        }
        reasons.extend(outcome.reasons);
        let outcome = Outcome { reasons, ..outcome };
        if let Some(body) = outcome.answer.json() {
            session.answers.push(body);
        }
        outcomes.insert(endpoint.id().to_owned(), outcome);
    }
    Ok(outcomes)
}

/// What the runners need: the app, the bundle folders, the variables the key gives
/// every call, the copy's hit log and the data folder each runner is started with,
/// so that none of them opens the user's own profile.
struct Callers<'a> {
    app: &'a Path,
    folders: Folders,
    environment: BTreeMap<String, String>,
    hit_log: Option<&'a Path>,
    data_dir: PathBuf,
}

/// A running MCP server and the bundle it serves.
struct Served {
    api_json: PathBuf,
    client: Client,
    tools: Vec<Tool>,
}

/// What one call came back with: the runner's answer and the lines the copy logged meanwhile.
struct Replied {
    answer: Answer,
    hits: Option<Vec<Hit>>,
}

impl Replied {
    /// Nothing was called, because of `reason`.
    fn refused(reason: String) -> Self {
        Self {
            answer: Answer {
                error: Some(reason),
                ..Answer::default()
            },
            hits: None,
        }
    }
}

impl Callers<'_> {
    /// The variables of the key and the data folder of this run.
    fn environment(&self) -> BTreeMap<String, String> {
        let mut environment = self.environment.clone();
        environment.insert(
            "REVER_USER_DATA_DIR".to_owned(),
            self.data_dir.display().to_string(),
        );
        environment
    }

    /// Where the copy's hit log stands now. `None` when the copy logs nothing.
    fn mark(&self) -> Option<Mark<'_>> {
        let path = self.hit_log?;
        let lines = fs::read_to_string(path).map_or(0, |text| text.lines().count());
        Some(Mark { path, lines })
    }

    /// `rever api call` of the plan, with the bundle of `role`.
    fn command_line(&self, role: Option<&str>, plan: Plan) -> Replied {
        let mark = self.mark();
        let mut command = Command::new(self.app);
        command
            .args(["api", "call"])
            .arg(self.folders.api_json(role))
            .arg(&plan.command);
        for (name, value) in plan.flags() {
            command.arg(format!("--{name}")).arg(value);
        }
        let answer = match command
            .envs(self.environment())
            .stdin(Stdio::null())
            .output()
        {
            Ok(output) if output.status.success() => Answer::of_output(&output.stdout),
            Ok(output) => Answer {
                error: Some(String::from_utf8_lossy(&output.stderr).trim().to_owned()),
                ..Answer::default()
            },
            Err(error) => Answer {
                error: Some(format!("{} api call: {error}", self.app.display())),
                ..Answer::default()
            },
        };
        Replied {
            answer,
            hits: mark.as_ref().map(Mark::hits_since),
        }
    }

    /// `tools/call` of the plan through the server of the bundle of `role`. The
    /// second answer is how many tools that server lists.
    fn mcp(
        &self,
        servers: &mut Vec<Served>,
        role: Option<&str>,
        plan: Plan,
    ) -> Result<(Replied, usize), String> {
        let api_json = self.folders.api_json(role);
        if !servers.iter().any(|served| served.api_json == api_json) {
            let mut client = Client::serve(self.app, &api_json, &self.environment())?;
            client.initialize()?;
            let tools = client.tools()?;
            servers.push(Served {
                api_json: api_json.clone(),
                client,
                tools,
            });
        }
        let served = servers
            .iter_mut()
            .find(|served| served.api_json == api_json)
            .expect("the server was just started or found");
        let tools = served.tools.len();
        let Some(tool) = served.tools.iter().find(|tool| tool.name == plan.command) else {
            return Ok((
                Replied::refused(format!("no tool of the server is named {}", plan.command)),
                tools,
            ));
        };
        let mark = self.mark();
        let arguments = plan.tool_arguments(&tool.types);
        let called = served.client.call(&plan.command, &arguments)?;
        Ok((
            Replied {
                answer: Answer::of_tool(&called),
                hits: mark.as_ref().map(Mark::hits_since),
            },
            tools,
        ))
    }
}

/// One endpoint through one runner: the command that was called, what it answered and
/// why that is not enough. No reason means it passed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Outcome {
    command: String,
    answer: Answer,
    reasons: Vec<String>,
}

impl Outcome {
    /// Nothing was called, because of `reason`.
    fn refused(command: String, reason: String) -> Self {
        Self {
            command,
            answer: Answer::default(),
            reasons: vec![reason],
        }
    }

    /// The plan was called and `replied` came back.
    fn checked(
        plan: &Plan,
        endpoint: &Endpoint,
        account: Option<String>,
        replied: Replied,
    ) -> Self {
        let answer = replied.answer;
        let mut reasons = Vec::new();
        if let Some(error) = &answer.error {
            reasons.push(error.clone());
        } else {
            let status = answer
                .status
                .map_or_else(|| "none".to_owned(), |s| s.to_string());
            match (answer.status, endpoint.status) {
                (Some(got), Some(want)) if got != want => {
                    reasons.push(format!("status {status} not {want}"));
                }
                (Some(got), None) if !(200..300).contains(&got) => {
                    reasons.push(format!("status {status} is no success"));
                }
                _ => {}
            }
            if !endpoint.keys.is_empty() {
                match answer.json() {
                    Some(body) => reasons.extend(
                        endpoint
                            .keys
                            .iter()
                            .filter(|key| body.get(key.as_str()).is_none_or(Value::is_null))
                            .map(|key| format!("the answer has no {key}")),
                    ),
                    None => reasons.push("the answer is not JSON".to_owned()),
                }
            }
            if let Some(hits) = &replied.hits
                && let Some(hit) = hits.iter().find(|hit| plan.expected.received(hit))
            {
                if let (Some(sent), Some(got)) = (&plan.expected.body, &hit.body)
                    && shape(sent) != *got
                {
                    reasons.push(format!(
                        "the copy received the body {got} and not {}",
                        shape(sent)
                    ));
                }
                if let (Some(account), Some(caller)) = (account, hit.caller.as_deref())
                    && caller != account
                {
                    reasons.push(format!("the copy took the call as {caller}"));
                }
            } else if let Some(hits) = &replied.hits {
                reasons.push(format!(
                    "the copy did not log {}. It logged {}.",
                    plan.expected.target(),
                    if hits.is_empty() {
                        "nothing".to_owned()
                    } else {
                        hits.iter()
                            .map(Hit::target)
                            .collect::<Vec<_>>()
                            .join(" and ")
                    }
                ));
            }
        }
        Self {
            command: plan.command.clone(),
            answer,
            reasons,
        }
    }
}

/// What a runner answered to one call: the first line `HTTP <status>` and the body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Answer {
    status: Option<u16>,
    body: String,
    /// Why nothing was answered, in the runner's words.
    error: Option<String>,
}

impl Answer {
    /// The stdout of a `rever api call` that ended well.
    fn of_output(stdout: &[u8]) -> Self {
        let text = String::from_utf8_lossy(stdout);
        let text: &str = &text;
        let (status, body) = text.split_once('\n').unwrap_or((text, ""));
        Self {
            status: status
                .strip_prefix("HTTP ")
                .and_then(|status| status.trim().parse().ok()),
            body: body.to_owned(),
            ..Self::default()
        }
    }

    /// The answer of a tool, which fails with a text instead of an HTTP status.
    fn of_tool(called: &Called) -> Self {
        if called.failed {
            Self {
                error: Some(called.text.trim().to_owned()),
                ..Self::default()
            }
        } else {
            Self::of_output(called.text.as_bytes())
        }
    }

    /// The JSON value the body starts with. A hint printed after it is not part of it.
    fn json(&self) -> Option<Value> {
        let start = self.body.find(['{', '['])?;
        serde_json::Deserializer::from_str(&self.body[start..])
            .into_iter::<Value>()
            .next()?
            .ok()
    }
}

/// The call of one endpoint of the key through the export: which command, with which
/// values, and what the copy should receive.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Plan {
    command: String,
    arguments: Vec<(String, Value)>,
    expected: Expected,
}

/// What the copy should receive for one call.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Expected {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    /// The JSON body, when the command sends one.
    body: Option<Value>,
}

impl Expected {
    /// The request as a hit log writes it.
    fn target(&self) -> String {
        target(&self.method, &self.path, &self.query)
    }

    /// Whether the copy's `hit` is this request: same method, path and query.
    fn received(&self, hit: &Hit) -> bool {
        self.method.eq_ignore_ascii_case(&hit.method)
            && decode(&hit.path) == decode(&self.path)
            && sorted(&hit.query) == sorted(&self.query)
    }
}

/// `<METHOD> <path>?<query>`, as a hit log writes a request.
fn target(method: &str, path: &str, query: &[(String, String)]) -> String {
    let query: Vec<String> = query
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    let query = match query.is_empty() {
        true => String::new(),
        false => format!("?{}", query.join("&")),
    };
    format!("{method} {path}{query}")
}

/// The pairs read as text and in order, so that two spellings of one query compare.
fn sorted(pairs: &[(String, String)]) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = pairs
        .iter()
        .map(|(name, value)| (decode(name), decode(value)))
        .collect();
    pairs.sort();
    pairs
}

impl Plan {
    /// The call of `endpoint` through the export, with the flag values `values` adds
    /// to the key's examples. `Err` names the command, or `-`, and why there is no call.
    fn of(
        session: &Session<'_>,
        endpoint: &Endpoint,
        values: &BTreeMap<String, Value>,
    ) -> Result<Self, (String, String)> {
        let command = find(session.bundle, endpoint).map_err(|reason| ("-".to_owned(), reason))?;
        let arguments = arguments(command, endpoint, values, session)
            .map_err(|reason| (command.name.clone(), reason))?;
        Ok(Self::new(command, arguments))
    }

    fn new(command: &Flags, arguments: Vec<(String, Value)>) -> Self {
        let text = |name: &str| {
            arguments
                .iter()
                .find(|(argument, _)| argument == name)
                .map_or_else(String::new, |(_, value)| plain(value))
        };
        let path = command
            .params
            .keys()
            .fold(command.path.clone(), |path, name| {
                path.replace(&format!("{{{name}}}"), &text(name))
            });
        let query: Vec<(String, String)> = command
            .query
            .keys()
            .filter(|name| arguments.iter().any(|(argument, _)| argument == *name))
            .map(|name| (name.clone(), text(name)))
            .collect();
        let body = command
            .body
            .as_ref()
            .and_then(|body| body.json.as_ref())
            .map(|fields| {
                Value::Object(
                    fields
                        .keys()
                        .filter_map(|name| {
                            arguments
                                .iter()
                                .find(|(argument, _)| argument == name)
                                .map(|(name, value)| (name.clone(), value.clone()))
                        })
                        .collect(),
                )
            });
        Self {
            command: command.name.clone(),
            arguments,
            expected: Expected {
                method: command.method.clone(),
                path,
                query,
                body,
            },
        }
    }

    /// The flags of `rever api call`: every value as text.
    fn flags(&self) -> Vec<(String, String)> {
        self.arguments
            .iter()
            .map(|(name, value)| (name.clone(), plain(value)))
            .collect()
    }

    /// The arguments of `tools/call`, each typed as the tool's schema says.
    fn tool_arguments(&self, types: &BTreeMap<String, String>) -> Value {
        Value::Object(
            self.arguments
                .iter()
                .map(|(name, value)| {
                    (
                        name.clone(),
                        typed(value, types.get(name).map(String::as_str)),
                    )
                })
                .collect(),
        )
    }
}

/// The command of the export that is the copy's `endpoint`: same method, and a path
/// that differs only in a placeholder.
fn find<'a>(bundle: &'a Bundle, endpoint: &Endpoint) -> Result<&'a Flags, String> {
    let found: Vec<&Flags> = bundle
        .endpoints
        .iter()
        .map(|exported| &exported.command)
        .filter(|command| {
            command.method.eq_ignore_ascii_case(&endpoint.method)
                && same_path(&command.path, &endpoint.path)
        })
        .collect();
    match found.as_slice() {
        [] => Err("no command of the export is this endpoint".to_owned()),
        [one] => Ok(one),
        many => Err(format!(
            "the export splits the endpoint into {}",
            many.iter()
                .map(|command| command.name.as_str())
                .collect::<Vec<_>>()
                .join(" and ")
        )),
    }
}

/// A path parameter and its fixed suffix, as in `{id}.bin` or `:id`.
fn placeholder(segment: &str) -> Option<(&str, &str)> {
    let (stem, suffix) = segment.split_at(segment.find('.').unwrap_or(segment.len()));
    let name = stem
        .strip_prefix(':')
        .or_else(|| stem.strip_prefix('{')?.strip_suffix('}'))?;
    (!name.is_empty()).then_some((name, suffix))
}

fn segments(path: &str) -> Vec<&str> {
    path.split('?')
        .next()
        .unwrap_or_default()
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect()
}

/// Whether `exported` and `key` are one path: as many segments, and in each either
/// the same text or a placeholder on one side.
fn same_path(exported: &str, key: &str) -> bool {
    let (exported, key) = (segments(exported), segments(key));
    exported.len() == key.len()
        && exported.iter().zip(&key).all(|(exported, key)| {
            match (placeholder(exported), placeholder(key)) {
                (Some((_, a)), Some((_, b))) => a == b,
                (Some((_, suffix)), None) => key.len() > suffix.len() && key.ends_with(suffix),
                (None, Some((_, suffix))) => {
                    exported.len() > suffix.len() && exported.ends_with(suffix)
                }
                (None, None) => exported == key,
            }
        })
}

/// The value of every flag the call of `command` for `endpoint` has. A path
/// placeholder takes the segment of the key's path at its place when that is a
/// value, else the value named like the key spells it or like the flag, else what an
/// earlier answer holds under either name. A query field and a body field take the value named like them.
fn arguments(
    command: &Flags,
    endpoint: &Endpoint,
    values: &BTreeMap<String, Value>,
    session: &Session<'_>,
) -> Result<Vec<(String, Value)>, String> {
    let path = segments(&command.path);
    let key_path = segments(&endpoint.path);
    let mut arguments: Vec<(String, Value)> = Vec::new();
    // The names of the key that gave a path placeholder its value.
    let mut named: Vec<&str> = Vec::new();
    for name in command.params.keys() {
        let key_segment = path.iter().zip(&key_path).find_map(|(segment, key)| {
            let (param, suffix) = placeholder(segment)?;
            if param != name {
                return None;
            }
            key.strip_suffix(suffix)
        });
        // The key may spell the placeholder another way: `{sku}` against `{id0}`.
        let key_name = key_segment.and_then(placeholder).map(|(key, _)| key);
        let value = match key_segment.filter(|_| key_name.is_none()) {
            Some(segment) => Some(Value::String(decode(segment))),
            _ => match key_name
                .and_then(|key| values.get(key))
                .or_else(|| values.get(name))
            {
                Some(value) => Some(value.clone()),
                None => key_name
                    .and_then(|key| session.chained(key))
                    .or_else(|| session.chained(name))
                    .map(Value::String),
            },
        };
        named.extend(key_name);
        arguments.push((
            name.clone(),
            value.ok_or_else(|| {
                format!("no value for --{name} in the key or in an earlier answer")
            })?,
        ));
    }
    for (name, required) in command.fields() {
        match values.get(name).cloned() {
            Some(value) => arguments.push((name.to_owned(), value)),
            None if required => {
                return Err(format!("no value for the required --{name} in the key"));
            }
            None => {}
        }
    }
    for name in values.keys() {
        let a_flag = arguments.iter().any(|(argument, _)| argument == name);
        if !a_flag && !named.contains(&name.as_str()) {
            return Err(format!(
                "the export has no flag --{name} the key gives a value"
            ));
        }
    }
    Ok(arguments)
}

/// The values for a second try of `endpoint` through `command` once the copy
/// answered 404: those of the key with every id of the path replaced by the one
/// the latest answer holds under the name the key gives that id. An id of the key
/// may be one of an earlier run of the copy, as a checkout left open. `None` when
/// nothing changes.
fn revived(
    command: &Flags,
    endpoint: &Endpoint,
    answers: &[Value],
) -> Option<BTreeMap<String, Value>> {
    let path = segments(&command.path);
    let key_path = segments(&endpoint.path);
    let mut values = endpoint.example.clone();
    let mut changed = false;
    for name in command.params.keys() {
        let Some(at) = path
            .iter()
            .position(|segment| placeholder(segment).is_some_and(|(key, _)| key == name))
        else {
            continue;
        };
        // A concrete segment of the key's path names no field of an answer.
        let Some((id, _)) = key_path.get(at).and_then(|segment| placeholder(segment)) else {
            continue;
        };
        // The latest answer, and only a field of its own: a nested `id` is another record's.
        let found = answers
            .iter()
            .rev()
            .find_map(|answer| answer.get(id))
            .filter(|value| value.is_string() || value.is_number());
        let Some(found) = found else {
            continue;
        };
        // The first try went with the id the key gives, or with none at all.
        if values.get(id) != Some(found) {
            values.remove(id);
            values.insert(name.clone(), found.clone());
            changed = true;
        }
    }
    changed.then_some(values)
}

/// A value as a command line gives it: text.
fn plain(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// A value typed as the schema says. Text that does not read as that type stays as
/// it is: the tool then answers that the value does not fit, which is what is checked.
fn typed(value: &Value, schema: Option<&str>) -> Value {
    match (schema, value) {
        (Some("number"), Value::String(text)) => {
            serde_json::from_str(text).unwrap_or_else(|_| value.clone())
        }
        (Some("boolean"), Value::String(text)) if text == "true" => Value::Bool(true),
        (Some("boolean"), Value::String(text)) if text == "false" => Value::Bool(false),
        (Some("string"), Value::Number(number)) => Value::String(number.to_string()),
        (Some("string"), Value::Bool(flag)) => Value::String(flag.to_string()),
        _ => value.clone(),
    }
}

/// The type shape of a value, as a copy of `scan-sites` writes the body it received
/// (`scan-sites/src/site.rs`): an array by its first item.
fn shape(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.first().map(shape).into_iter().collect()),
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(name, value)| (name.clone(), shape(value)))
                .collect(),
        ),
        Value::String(_) => json!("string"),
        Value::Number(number) if number.is_i64() || number.is_u64() => json!("integer"),
        Value::Number(_) => json!("number"),
        Value::Bool(_) => json!("boolean"),
        Value::Null => json!("null"),
    }
}

/// `a%20b` as `a b`. Text with no escape reads the same.
fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let digit = |index: usize| {
            bytes
                .get(index)
                .and_then(|byte| (*byte as char).to_digit(16))
                .map(|digit| digit as u8)
        };
        if bytes[at] == b'%'
            && let (Some(high), Some(low)) = (digit(at + 1), digit(at + 2))
        {
            out.push(high * 16 + low);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The value of the first field named `name` in `value`, as text.
fn field(value: &Value, name: &str) -> Option<String> {
    match value {
        Value::Object(fields) => fields.iter().find_map(|(key, value)| {
            if key != name {
                return field(value, name);
            }
            match value {
                Value::String(text) => Some(text.clone()),
                Value::Object(_) | Value::Array(_) | Value::Null => None,
                other => Some(other.to_string()),
            }
        }),
        Value::Array(items) => items.iter().find_map(|item| field(item, name)),
        _ => None,
    }
}

/// One request the copy received, as its hit log says.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Hit {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    /// The type shape of the JSON body the copy received.
    body: Option<Value>,
    /// The role the copy took the call as.
    caller: Option<String>,
}

impl Hit {
    /// The hit of one line of a hit log: a JSON object, as a copy of `scan-sites`
    /// writes it, or `<time> <METHOD> <path?query>`, as the old harness writes it.
    fn parse(line: &str) -> Option<Self> {
        let line = line.trim();
        if line.starts_with('{') {
            let value: Value = serde_json::from_str(line).ok()?;
            let (path, of_path) = split_target(value["path"].as_str()?);
            let query = match &value["query"] {
                Value::Object(fields) => fields
                    .iter()
                    .map(|(name, value)| (name.clone(), plain(value)))
                    .collect(),
                Value::String(text) if !text.is_empty() => pairs(text.trim_start_matches('?')),
                _ => of_path,
            };
            return Some(Self {
                method: value["method"].as_str()?.to_owned(),
                path,
                query,
                body: value.get("body").filter(|body| body.is_object()).cloned(),
                caller: value["caller"]
                    .as_str()
                    .filter(|caller| !caller.is_empty())
                    .map(str::to_owned),
            });
        }
        let mut words = line.split_whitespace();
        // A time has a colon. A method has none.
        let (method, target) = match words.next()? {
            first if first.contains(':') => (words.next()?, words.next()?),
            first => (first, words.next()?),
        };
        let (path, query) = split_target(target);
        // A copy of `scan-sites` goes on with the status, the account it took the
        // call as, and the shape of the JSON body it received (`null` for none).
        let mut rest: Vec<&str> = words.collect();
        let status = rest.first().and_then(|word| word.parse::<u16>().ok());
        if status.is_some() {
            rest.remove(0);
        }
        let caller = (!rest.is_empty()).then(|| rest.remove(0).to_owned());
        let body = match rest.join(" ").as_str() {
            "" | "null" => None,
            shape => serde_json::from_str(shape).ok(),
        };
        Some(Self {
            method: method.to_owned(),
            path,
            query,
            body,
            caller,
        })
    }

    fn target(&self) -> String {
        target(&self.method, &self.path, &self.query)
    }
}

/// A path with its query split off: the path, and the query's pairs.
fn split_target(target: &str) -> (String, Vec<(String, String)>) {
    match target.split_once('?') {
        Some((path, query)) => (path.to_owned(), pairs(query)),
        None => (target.to_owned(), Vec::new()),
    }
}

/// The pairs of `a=1&b=2`.
fn pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((name, value)) => (name.to_owned(), value.to_owned()),
            None => (part.to_owned(), String::new()),
        })
        .collect()
}

/// Where the copy's hit log stood when a call began.
struct Mark<'a> {
    path: &'a Path,
    lines: usize,
}

impl Mark<'_> {
    /// The hits logged since the mark.
    fn hits_since(&self) -> Vec<Hit> {
        fs::read_to_string(self.path)
            .unwrap_or_default()
            .lines()
            .skip(self.lines)
            .filter_map(Hit::parse)
            .collect()
    }
}

/// The export, as `rever api export` wrote it: what the runners read.
#[derive(Clone, Debug, Deserialize)]
struct Bundle {
    endpoints: Vec<Exported>,
}

#[derive(Clone, Debug, Deserialize)]
struct Exported {
    command: Flags,
}

/// One command of the export: its flags by name, with whether each is required.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Flags {
    name: String,
    method: String,
    path: String,
    #[serde(default)]
    params: BTreeMap<String, Field>,
    #[serde(default)]
    query: BTreeMap<String, Field>,
    #[serde(default)]
    headers: BTreeMap<String, Field>,
    #[serde(default)]
    body: Option<Body>,
}

impl Flags {
    /// Every query field and JSON body field with whether it is required.
    fn fields(&self) -> Vec<(&str, bool)> {
        self.headers
            .iter()
            .chain(&self.query)
            .chain(
                self.body
                    .iter()
                    .filter_map(|body| body.json.as_ref())
                    .flat_map(|fields| fields.iter()),
            )
            .map(|(name, field)| (name.as_str(), field.required))
            .collect()
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
struct Field {
    #[serde(default)]
    required: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct Body {
    #[serde(default)]
    json: Option<BTreeMap<String, Field>>,
}

impl Bundle {
    /// The bundle at `path`.
    fn load(path: &Path) -> Result<Self, String> {
        let text =
            fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        serde_json::from_str(&text)
            .map_err(|error| format!("{}: not an API bundle: {error}", path.display()))
    }
}

/// `rever api export` of the capture. The folder it wrote is the first line.
fn export(options: &Options) -> Result<PathBuf, String> {
    let output = Command::new(&options.app)
        .args(["api", "export"])
        .arg(&options.capture)
        .arg("--out")
        .arg(&options.out)
        .env("REVER_USER_DATA_DIR", &options.out)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("{} api export: {error}", options.app.display()))?;
    if !output.status.success() {
        return Err(format!(
            "{} api export {}: {}",
            options.app.display(),
            options.capture.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .map(PathBuf::from)
        .ok_or_else(|| "rever api export printed no folder".to_owned())
}

/// Sets `"writes": true` in the bundle, the step its README gives for a write to run.
/// Only for a bundle whose base URL is on this machine.
fn turn_writes_on(api_json: &Path) -> Result<(), String> {
    let text =
        fs::read_to_string(api_json).map_err(|error| format!("{}: {error}", api_json.display()))?;
    let Ok(mut bundle) = serde_json::from_str::<Value>(&text) else {
        return Ok(());
    };
    let base = bundle["baseUrl"].as_str().unwrap_or_default();
    if !crate::truth::on_this_machine(base) {
        return Err(format!(
            "{}: the bundle calls {base}, which is not on this machine, so its writes stay off",
            api_json.display()
        ));
    }
    if bundle["writes"].as_bool() == Some(true) {
        return Ok(());
    }
    bundle["writes"] = Value::Bool(true);
    fs::write(
        api_json,
        serde_json::to_string_pretty(&bundle).unwrap_or_default(),
    )
    .map_err(|error| format!("{}: {error}", api_json.display()))
}

/// Asks the copy to start clean: `POST /__reset` brings its data back and empties its
/// log. A copy without the route answers 404 and keeps what it holds.
fn reset(url: &str) {
    let Some(authority) = crate::truth::host_port(url) else {
        return;
    };
    let Some(address) = authority
        .to_socket_addrs()
        .ok()
        .and_then(|mut addresses| addresses.next())
    else {
        return;
    };
    let Ok(mut stream) = TcpStream::connect(address) else {
        return;
    };
    let _ = stream.write_all(
        format!(
            "POST {RESET} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.read_to_end(&mut Vec::new());
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| arg.to_string()).collect()
    }

    /// A key read as from a file.
    fn key(text: &str) -> Key {
        Key::load(text, Path::new("key.json")).expect("the key reads")
    }

    /// The export as `rever api export` writes it.
    fn bundle(text: &str) -> Bundle {
        serde_json::from_str(text).expect("a bundle")
    }

    /// What a runner answered, with the hits the copy logged meanwhile.
    fn replied(text: &str, hits: &[Hit]) -> Replied {
        Replied {
            answer: Answer::of_output(text.as_bytes()),
            hits: Some(hits.to_vec()),
        }
    }

    /// What a pass asked of the transport: the command, the role whose bundle it
    /// runs with, and the flags.
    type Asked = (String, Option<String>, Vec<(String, String)>);

    /// A hit the old harness logs for `method path` with the query `query` (`?a=1`).
    fn hit(method: &str, path: &str, query: &str) -> Hit {
        let (path, query) = split_target(&format!("{path}{query}"));
        Hit {
            method: method.to_owned(),
            path,
            query,
            body: None,
            caller: None,
        }
    }

    const SHOP: &str = r#"{
      "url": "http://127.0.0.1:8200/",
      "accounts": [{ "user": "demo@example.test", "password": "demo-pass", "role": "user" }],
      "endpoints": [
        { "method": "POST", "path": "/api/auth/login", "body": { "user": "string", "password": "string" }, "auth": "none" },
        { "method": "GET", "path": "/api/products", "auth": "none" },
        { "method": "GET", "path": "/api/products/{sku}", "auth": "none" },
        { "method": "POST", "path": "/api/reviews", "body": { "rating": "integer" }, "auth": "user", "danger": true,
          "example": { "rating": 5 } }
      ]
    }"#;

    /// A key with two accounts of two roles.
    const ROLES: &str = r#"{
      "url": "http://127.0.0.1:8200/",
      "accounts": [
        { "user": "admin@example.test", "password": "admin-pass", "role": "admin" },
        { "user": "editor@example.test", "password": "editor-pass", "role": "editor" }
      ],
      "endpoints": [
        { "id": "login", "method": "POST", "path": "/api/auth/login" },
        { "method": "GET", "path": "/api/products", "auth": "admin" },
        { "method": "POST", "path": "/api/reviews", "auth": "editor", "danger": true, "example": { "rating": 5 } }
      ]
    }"#;

    const EXPORT: &str = r#"{
      "baseUrl": "http://127.0.0.1:8200",
      "auth": { "mode": "env", "env": { "authorization": "REVER_API_AUTHORIZATION" } },
      "endpoints": [
        { "command": { "name": "post-api-auth-login", "method": "POST", "path": "/api/auth/login", "params": {}, "query": {},
            "body": { "json": { "user": { "kind": "string", "required": true }, "password": { "kind": "string", "required": true } } } } },
        { "command": { "name": "get-api-products", "method": "GET", "path": "/api/products", "params": {}, "query": {}, "body": null } },
        { "command": { "name": "get-api-products-id0", "method": "GET", "path": "/api/products/{id0}", "params": { "id0": { "kind": "string", "required": true } }, "query": {}, "body": null } },
        { "command": { "name": "post-api-reviews", "method": "POST", "path": "/api/reviews", "params": {}, "query": {},
            "body": { "json": { "rating": { "kind": "int", "required": true } } } } }
      ]
    }"#;

    /// The plan of the endpoint in `endpoint` (JSON) through `export`, with `values`
    /// as the key's examples, after the answers `earlier`.
    fn plan_through(
        export: &str,
        endpoint: &str,
        values: Value,
        earlier: &[Value],
    ) -> Result<Plan, (String, String)> {
        let (key, bundle) = (key(SHOP), bundle(export));
        let mut session = Session::new(&key, &bundle);
        session.answers = earlier.to_vec();
        let endpoint: Endpoint = serde_json::from_str(endpoint).expect("an endpoint");
        let values: BTreeMap<String, Value> = serde_json::from_value(values).expect("values");
        Plan::of(&session, &endpoint, &values)
    }

    /// The reasons of the endpoint in `endpoint` (JSON) when its plan was answered
    /// `text` and the copy logged `hits`. `None` when the copy logs nothing.
    fn reasons(endpoint: &str, text: &str, hits: Option<&[Hit]>) -> Vec<String> {
        let (key, bundle) = (key(SHOP), bundle(EXPORT));
        let endpoint: Endpoint = serde_json::from_str(endpoint).expect("an endpoint");
        let session = Session::new(&key, &bundle);
        let plan = Plan::of(&session, &endpoint, &endpoint.example).expect("a plan");
        Outcome::checked(
            &plan,
            &endpoint,
            key.account_of(endpoint.role()),
            Replied {
                answer: Answer::of_output(text.as_bytes()),
                hits: hits.map(<[Hit]>::to_vec),
            },
        )
        .reasons
    }

    mod key {
        use super::*;

        #[test]
        fn an_endpoint_without_an_id_is_named_by_method_and_path() {
            let key = key(SHOP);
            assert_eq!(key.endpoints[1].id(), "GET /api/products");
        }

        #[test]
        fn the_accounts_become_sign_ins_one_per_role() {
            let sign_ins = key(SHOP).sign_ins;
            assert_eq!(
                (
                    sign_ins.len(),
                    sign_ins[0].role.as_str(),
                    sign_ins[0].call.as_str(),
                    sign_ins[0].values["user"].clone(),
                    sign_ins[0].values["password"].clone(),
                ),
                (
                    1,
                    "user",
                    "POST /api/auth/login",
                    json!("demo@example.test"),
                    json!("demo-pass")
                )
            );
        }

        #[test]
        fn a_call_of_any_signed_in_user_takes_the_first_account() {
            // The role `user` of a call means any signed-in account. The key has
            // an admin and an editor and no account of that role.
            let mut value: Value = serde_json::from_str(ROLES).expect("JSON");
            value
                .get_mut("endpoints")
                .and_then(Value::as_array_mut)
                .expect("a list")
                .push(json!({ "id": "roles", "method": "GET", "path": "/api/admin/roles", "auth": "user" }));
            let key = Key::load(&value.to_string(), Path::new("key.json")).expect("a key");
            let roles = key.endpoint("roles").expect("the endpoint");
            assert_eq!(
                (roles.role(), key.account_of(roles.role())),
                (Some("admin"), Some("admin@example.test".to_owned()))
            );
        }

        #[test]
        fn each_account_of_the_key_signs_in_for_its_role() {
            let key = key(ROLES);
            let sign_ins: Vec<(&str, &str, &Value)> = key
                .sign_ins
                .iter()
                .map(|sign_in| {
                    (
                        sign_in.role.as_str(),
                        sign_in.call.as_str(),
                        &sign_in.values["password"],
                    )
                })
                .collect();
            assert_eq!(
                sign_ins,
                [
                    ("admin", "login", &json!("admin-pass")),
                    ("editor", "login", &json!("editor-pass")),
                ]
            );
        }

        #[test]
        fn the_sign_in_of_an_account_calls_the_login_endpoint_by_its_id() {
            let key = key(r#"{
              "url": "http://127.0.0.1:8200/",
              "accounts": [{ "user": "demo@example.test", "password": "demo-pass", "role": "user" }],
              "endpoints": [
                { "id": "login", "method": "POST", "path": "/api/auth/login" },
                { "id": "me", "method": "GET", "path": "/api/auth/me", "auth": "user" }
              ]
            }"#);
            assert_eq!(
                (key.sign_ins[0].call.as_str(), key.ordered().len()),
                ("login", 2)
            );
        }

        #[test]
        fn a_sign_in_that_calls_no_endpoint_is_refused() {
            let error = Key::load(
                r#"{ "url": "http://127.0.0.1:8200/", "accounts": [{ "user": "u", "password": "p", "role": "user" }],
                    "endpoints": [{ "id": "A", "method": "GET", "path": "/api/a" }] }"#,
                Path::new("k.json"),
            )
            .expect_err("no login endpoint");
            assert_eq!(
                error,
                "k.json: the sign-in for the role user calls POST /api/auth/login, which is not an endpoint of the key"
            );
        }

        #[test]
        fn a_key_whose_copy_is_not_on_this_machine_is_refused() {
            let error = Key::load(
                r#"{ "url": "https://shop.example/", "endpoints": [{ "method": "GET", "path": "/api/a" }] }"#,
                Path::new("k.json"),
            )
            .expect_err("a public host");
            assert!(
                error.starts_with("k.json: ") && error.contains("not on this machine"),
                "{error}"
            );
        }

        #[test]
        fn writes_are_turned_on_only_for_a_bundle_of_a_copy_on_this_machine() {
            let dir =
                std::env::temp_dir().join(format!("scan-bench-writes-{}", std::process::id()));
            fs::create_dir_all(&dir).expect("a folder");
            let api_json = dir.join("api.json");
            let writes = |base: &str| {
                fs::write(
                    &api_json,
                    json!({ "baseUrl": base, "writes": false }).to_string(),
                )
                .expect("a bundle");
                let turned = turn_writes_on(&api_json);
                let now: Value =
                    serde_json::from_str(&fs::read_to_string(&api_json).expect("read"))
                        .expect("json");
                (turned, now["writes"].clone())
            };
            let local = writes("http://127.0.0.1:8200");
            let public = writes("https://shop.example");
            let _ = fs::remove_dir_all(&dir);
            assert_eq!(local, (Ok(()), json!(true)));
            assert!(
                public
                    .0
                    .as_ref()
                    .is_err_and(|error| error.contains("not on this machine")),
                "{:?}",
                public.0
            );
            assert_eq!(public.1, json!(false));
        }

        #[test]
        fn an_endpoint_listed_twice_is_refused() {
            let error = Key::load(
                r#"{ "url": "http://127.0.0.1:8200/", "endpoints": [
                    { "method": "GET", "path": "/api/a" }, { "id": "GET /api/a", "method": "GET", "path": "/api/a" } ] }"#,
                Path::new("k.json"),
            )
            .expect_err("twice");
            assert_eq!(error, "k.json: the endpoint GET /api/a is listed twice");
        }

        #[test]
        fn sign_ins_go_first_then_the_key_order_with_what_changes_the_copy_last() {
            let key = key(SHOP);
            let ids: Vec<&str> = key.ordered().iter().map(|e| e.id()).collect();
            assert_eq!(
                ids,
                [
                    "POST /api/auth/login",
                    "GET /api/products",
                    "GET /api/products/{sku}",
                    "POST /api/reviews"
                ]
            );
        }

        #[test]
        fn the_key_of_the_old_harness_reads_with_its_ids_and_its_hit_log() {
            let key = key(r#"{
              "url": "http://127.0.0.1:8120/", "server": "python3 server.py 8120 hits.log", "hits": "hits.log",
              "endpoints": [{ "id": "A1", "method": "GET", "path": "/api/users", "how": "load" }]
            }"#);
            assert_eq!(
                (
                    key.endpoints[0].id(),
                    key.endpoints[0].role(),
                    key.server.as_deref(),
                    key.hits.as_deref(),
                    key.sign_ins.len(),
                ),
                (
                    "A1",
                    None,
                    Some("python3 server.py 8120 hits.log"),
                    Some("hits.log"),
                    0
                )
            );
        }

        #[test]
        fn an_auth_other_than_none_is_the_role_a_call_needs() {
            let key = key(SHOP);
            assert_eq!(key.endpoints[3].role(), Some("user"));
        }
    }

    mod options {
        use super::*;

        #[test]
        fn a_run_folder_is_required() {
            assert_eq!(options(&args(&[])), Err(USAGE.to_owned()));
            assert!(options(&args(&["run", "--nope"])).is_err());
            assert!(options(&args(&["run", "--key"])).is_err());
        }

        #[test]
        fn the_capture_the_hits_and_the_key_come_from_the_run_folder() {
            let run = crate::scratch_root().join(format!("export-options-{}", std::process::id()));
            let _ = fs::remove_dir_all(&run);
            fs::create_dir_all(run.join("shelf")).expect("a shelf folder");
            fs::write(run.join("shelf/http_127.0.0.1_8200.json"), "{}").expect("a site file");
            fs::write(run.join("hits.log"), "").expect("a hit log");

            let parsed = options(&[run.display().to_string()]).expect("options");
            let _ = fs::remove_dir_all(&run);
            assert_eq!(
                (
                    parsed.capture,
                    parsed.hits,
                    parsed.key,
                    parsed.out,
                    parsed.app,
                ),
                (
                    run.join("shelf/http_127.0.0.1_8200.json"),
                    None,
                    run.join("key.json"),
                    run.join("export"),
                    PathBuf::from("target/debug/rever"),
                )
            );
        }

        #[test]
        fn the_hit_log_is_the_one_named_then_the_one_of_the_key_then_the_run_folders() {
            let run = crate::scratch_root().join(format!("export-hits-{}", std::process::id()));
            let _ = fs::remove_dir_all(&run);
            fs::create_dir_all(&run).expect("a run folder");
            fs::write(run.join("hits.log"), "").expect("a hit log");
            let mut options = Options {
                run: run.clone(),
                capture: run.join("capture.har"),
                key: run.join("keys/shop/ground-truth.json"),
                hits: None,
                server: None,
                app: PathBuf::from("rever"),
                out: run.join("export"),
            };
            let key: Key =
                serde_json::from_str(r#"{ "url": "http://127.0.0.1:8200/", "endpoints": [] }"#)
                    .expect("a key");
            // A key that names no log: the one of the run folder.
            assert_eq!(hit_log(&options, &key), Some(run.join("hits.log")));

            let key: Key = serde_json::from_str(
                r#"{ "url": "http://127.0.0.1:8200/", "hits": "hits.log", "endpoints": [] }"#,
            )
            .expect("a key");
            // A key names its log beside itself.
            assert_eq!(
                hit_log(&options, &key),
                Some(run.join("keys/shop/hits.log"))
            );

            options.hits = Some(PathBuf::from("/elsewhere/hits.log"));
            assert_eq!(
                hit_log(&options, &key),
                Some(PathBuf::from("/elsewhere/hits.log"))
            );
            let _ = fs::remove_dir_all(&run);
        }

        #[test]
        fn a_har_in_the_run_folder_is_the_capture_before_the_shelf() {
            let run = crate::scratch_root().join(format!("export-har-{}", std::process::id()));
            let _ = fs::remove_dir_all(&run);
            fs::create_dir_all(run.join("shelf")).expect("a shelf folder");
            fs::write(run.join("shelf/a.json"), "{}").expect("a site file");
            fs::write(run.join("capture.har"), "{}").expect("a HAR");

            let parsed = options(&[run.display().to_string()]).expect("options");
            let _ = fs::remove_dir_all(&run);
            assert_eq!(parsed.capture, run.join("capture.har"));
        }

        #[test]
        fn a_shelf_with_two_sites_names_no_capture() {
            let run = crate::scratch_root().join(format!("export-two-{}", std::process::id()));
            let _ = fs::remove_dir_all(&run);
            fs::create_dir_all(run.join("shelf")).expect("a shelf folder");
            fs::write(run.join("shelf/a.json"), "{}").expect("a site file");
            fs::write(run.join("shelf/b.json"), "{}").expect("a site file");

            let error = options(&[run.display().to_string()]).expect_err("no single capture");
            let _ = fs::remove_dir_all(&run);
            assert!(error.starts_with(USAGE), "{error}");
        }

        #[test]
        fn a_run_folder_without_a_capture_is_refused() {
            let error = options(&args(&["/no/such/run"])).expect_err("no capture");
            assert!(error.starts_with(USAGE), "{error}");
        }

        #[test]
        fn what_is_named_wins() {
            let parsed = options(&args(&[
                "run",
                "--capture",
                "c.har",
                "--key",
                "k.json",
                "--hits",
                "h.log",
                "--server",
                "scan-sites shop",
                "--app",
                "/bin/rever",
                "--out",
                "o",
            ]))
            .expect("options");
            assert_eq!(
                (
                    parsed.run,
                    parsed.capture,
                    parsed.key,
                    parsed.hits,
                    parsed.server.as_deref(),
                    parsed.app,
                    parsed.out,
                ),
                (
                    PathBuf::from("run"),
                    PathBuf::from("c.har"),
                    PathBuf::from("k.json"),
                    Some(PathBuf::from("h.log")),
                    Some("scan-sites shop"),
                    PathBuf::from("/bin/rever"),
                    PathBuf::from("o"),
                )
            );
        }
    }

    mod plan {
        use super::*;

        #[test]
        fn numeric_file_parameters_take_only_the_stem_of_a_matching_extension() {
            let export = EXPORT.replace("/api/products/{id0}", "/frames/{id0}.bin");
            for (path, values) in [
                ("/frames/{number}.bin", json!({"number":12})),
                ("/frames/12.bin", json!({})),
            ] {
                let key = json!({"method":"GET","path":path});
                let plan = plan_through(&export, &key.to_string(), values, &[]).expect("a plan");
                assert_eq!(plan.expected.path, "/frames/12.bin");
                assert_eq!(plan.flags()[0].1, "12");
            }
            assert!(!same_path("/frames/{id0}.bin", "/frames/{number}.csv"));
            assert!(!same_path("/frames/{id0}.bin", "/frames/12.csv"));
        }

        #[test]
        fn a_path_placeholder_takes_the_segment_of_the_key_path_at_its_place() {
            let plan = plan_through(
                EXPORT,
                r#"{ "method": "GET", "path": "/api/products/7" }"#,
                json!({}),
                &[],
            )
            .expect("a plan");
            assert_eq!(
                (plan.command.as_str(), plan.flags(), plan.expected.target()),
                (
                    "get-api-products-id0",
                    vec![("id0".to_owned(), "7".to_owned())],
                    "GET /api/products/7".to_owned()
                )
            );
        }

        #[test]
        fn a_placeholder_the_key_leaves_open_takes_its_example() {
            let endpoint = r#"{ "method": "GET", "path": "/api/products/{sku}", "example": { "sku": "L-1" } }"#;
            let plan =
                plan_through(EXPORT, endpoint, json!({ "sku": "L-1" }), &[]).expect("a plan");
            assert_eq!(plan.expected.path, "/api/products/L-1");
        }

        #[test]
        fn a_placeholder_with_no_example_takes_what_an_earlier_answer_holds() {
            let plan = plan_through(
                EXPORT,
                r#"{ "method": "GET", "path": "/api/products/{sku}" }"#,
                json!({}),
                &[json!({ "items": [{ "sku": "L-2", "name": "Lamp" }] })],
            )
            .expect("a plan");
            assert_eq!(
                (plan.expected.path.as_str(), plan.flags()[0].1.as_str()),
                ("/api/products/L-2", "L-2")
            );
        }

        #[test]
        fn a_value_named_like_the_flag_is_taken_too() {
            let plan = plan_through(
                EXPORT,
                r#"{ "method": "GET", "path": "/api/products/{sku}" }"#,
                json!({ "id0": "9" }),
                &[],
            )
            .expect("a plan");
            assert_eq!(plan.expected.target(), "GET /api/products/9");
        }

        #[test]
        fn a_placeholder_with_no_value_anywhere_leaves_no_call() {
            let error = plan_through(
                EXPORT,
                r#"{ "method": "GET", "path": "/api/products/{sku}" }"#,
                json!({}),
                &[],
            )
            .expect_err("no value");
            assert_eq!(
                error,
                (
                    "get-api-products-id0".to_owned(),
                    "no value for --id0 in the key or in an earlier answer".to_owned()
                )
            );
        }

        #[test]
        fn a_required_flag_with_no_value_leaves_no_call() {
            let error = plan_through(
                EXPORT,
                r#"{ "method": "POST", "path": "/api/reviews" }"#,
                json!({}),
                &[],
            )
            .expect_err("no value");
            assert_eq!(
                error,
                (
                    "post-api-reviews".to_owned(),
                    "no value for the required --rating in the key".to_owned()
                )
            );
        }

        #[test]
        fn a_value_the_export_has_no_flag_for_leaves_no_call() {
            let error = plan_through(
                EXPORT,
                r#"{ "method": "GET", "path": "/api/products" }"#,
                json!({ "nope": "1" }),
                &[],
            )
            .expect_err("no such flag");
            assert_eq!(
                error,
                (
                    "get-api-products".to_owned(),
                    "the export has no flag --nope the key gives a value".to_owned()
                )
            );
        }

        /// The export of a checkout: every call of it has the id of the one before.
        const CHECKOUT: &str = r#"{
          "baseUrl": "http://127.0.0.1:8200",
          "endpoints": [
            { "command": { "name": "get-api-checkout-id0", "method": "GET", "path": "/api/checkout/{id0}", "params": { "id0": { "kind": "string", "required": true } }, "query": {}, "body": null } },
            { "command": { "name": "put-api-checkout-id0-address", "method": "PUT", "path": "/api/checkout/{id0}/address", "params": { "id0": { "kind": "string", "required": true } }, "query": {},
                "body": { "json": { "line1": { "kind": "string", "required": true } } } } }
          ]
        }"#;

        fn checkout_endpoint() -> Endpoint {
            serde_json::from_str(
                r#"{ "method": "PUT", "path": "/api/checkout/{id}/address", "example": { "id": "ck_7003", "line1": "1 Main St" } }"#,
            )
            .expect("an endpoint")
        }

        #[test]
        fn a_second_try_takes_each_id_from_the_latest_answer_that_holds_one() {
            // `ck_7003` is an id of an earlier run of the copy. The checkout this
            // run made answered with its own.
            let (bundle, endpoint) = (bundle(CHECKOUT), checkout_endpoint());
            let command = find(&bundle, &endpoint).expect("a command");
            let answers = [
                json!({ "user": { "id": "u1" } }),
                json!({ "id": "ck_7001", "total": 55 }),
            ];
            let second = revived(command, &endpoint, &answers);
            assert_eq!(
                second,
                Some(
                    [
                        ("id0".to_owned(), json!("ck_7001")),
                        ("line1".to_owned(), json!("1 Main St")),
                    ]
                    .into_iter()
                    .collect()
                )
            );
        }

        #[test]
        fn there_is_no_second_try_when_no_answer_holds_such_an_id() {
            let (bundle, endpoint) = (bundle(CHECKOUT), checkout_endpoint());
            let command = find(&bundle, &endpoint).expect("a command");
            let second = revived(
                command,
                &endpoint,
                &[json!({ "user": { "id": "u1" } }), json!({ "ok": true })],
            );
            assert_eq!(second, None);
        }

        #[test]
        fn there_is_no_second_try_when_the_latest_answer_holds_the_id_of_the_key() {
            let (bundle, endpoint) = (bundle(CHECKOUT), checkout_endpoint());
            let command = find(&bundle, &endpoint).expect("a command");
            let second = revived(command, &endpoint, &[json!({ "id": "ck_7003" })]);
            assert_eq!(second, None);
        }

        #[test]
        fn an_endpoint_of_which_the_export_has_no_command_leaves_no_call() {
            let error = plan_through(
                EXPORT,
                r#"{ "method": "DELETE", "path": "/api/reviews/9" }"#,
                json!({}),
                &[],
            )
            .expect_err("no command");
            assert_eq!(
                error,
                (
                    "-".to_owned(),
                    "no command of the export is this endpoint".to_owned()
                )
            );
        }

        #[test]
        fn an_endpoint_two_commands_match_is_split() {
            let split = r#"{
              "baseUrl": "http://127.0.0.1:8200",
              "endpoints": [
                { "command": { "name": "get-api-products-7", "method": "GET", "path": "/api/products/7", "params": {} } },
                { "command": { "name": "get-api-products-id0", "method": "GET", "path": "/api/products/{id0}", "params": {} } }
              ]
            }"#;
            let error = plan_through(
                split,
                r#"{ "method": "GET", "path": "/api/products/7" }"#,
                json!({}),
                &[],
            )
            .expect_err("split");
            assert_eq!(
                error.1,
                "the export splits the endpoint into get-api-products-7 and get-api-products-id0"
            );
        }

        #[test]
        fn the_query_and_the_body_of_the_plan_are_what_the_copy_should_receive() {
            let catalog = r#"{
              "baseUrl": "http://127.0.0.1:8200",
              "endpoints": [
                { "command": { "name": "get-api-products", "method": "GET", "path": "/api/products", "params": {},
                    "query": { "category": { "kind": "string", "required": false }, "page": { "kind": "int", "required": true } } } },
                { "command": { "name": "post-api-reviews", "method": "POST", "path": "/api/reviews", "params": {}, "query": {},
                    "body": { "json": { "rating": { "kind": "int", "required": true }, "text": { "kind": "string", "required": false } } } } }
              ]
            }"#;
            let listed = plan_through(
                catalog,
                r#"{ "method": "GET", "path": "/api/products" }"#,
                json!({ "category": "lamp & light", "page": 2 }),
                &[],
            )
            .expect("a plan");
            assert_eq!(
                (
                    listed.flags(),
                    listed.expected.target(),
                    listed.expected.body,
                ),
                (
                    vec![
                        ("category".to_owned(), "lamp & light".to_owned()),
                        ("page".to_owned(), "2".to_owned()),
                    ],
                    "GET /api/products?category=lamp & light&page=2".to_owned(),
                    None,
                )
            );
            let review = plan_through(
                catalog,
                r#"{ "method": "POST", "path": "/api/reviews" }"#,
                json!({ "rating": 5, "text": "Great" }),
                &[],
            )
            .expect("a plan");
            assert_eq!(
                (
                    review.flags(),
                    review.expected.body.clone(),
                    review.expected.target()
                ),
                (
                    vec![
                        ("rating".to_owned(), "5".to_owned()),
                        ("text".to_owned(), "Great".to_owned()),
                    ],
                    Some(json!({ "rating": 5, "text": "Great" })),
                    "POST /api/reviews".to_owned()
                )
            );
        }

        #[test]
        fn tool_arguments_are_typed_as_the_tool_says() {
            let plan = plan_through(
                EXPORT,
                r#"{ "method": "POST", "path": "/api/reviews" }"#,
                json!({ "rating": "5" }),
                &[],
            )
            .expect("a plan");
            let number = Some("number");
            assert_eq!(
                (
                    plan.tool_arguments(
                        &[("rating".to_owned(), "number".to_owned())]
                            .into_iter()
                            .collect()
                    ),
                    plan.tool_arguments(&BTreeMap::new()),
                    typed(&json!(true), number),
                    typed(&json!("x"), number),
                ),
                (
                    json!({ "rating": 5 }),
                    json!({ "rating": "5" }),
                    json!(true),
                    json!("x"),
                )
            );
        }

        #[test]
        fn same_method_and_placeholder_paths_are_one_endpoint() {
            for (exported, key_path, same) in [
                ("/api/products/{id0}", "/api/products/7", true),
                ("/api/products/{id0}", "/api/products/{sku}", true),
                ("/api/products/{id0}", "/api/products/:sku", true),
                ("/api/products/{id0}/reviews", "/api/products/7", false),
                ("/api/products/7", "/api/products/7", true),
                ("/api/products/7", "/api/products/8", false),
            ] {
                assert_eq!(
                    same_path(exported, key_path),
                    same,
                    "{exported} and {key_path}"
                );
            }
        }
    }

    mod outcome {
        use super::*;

        const REVIEW: &str =
            r#"{ "method": "POST", "path": "/api/reviews", "example": { "rating": 5 } }"#;
        const LIST: &str = r#"{ "method": "GET", "path": "/api/products" }"#;

        /// A hit a copy of `scan-sites` logs.
        fn logged(method: &str, path: &str, body: Value, caller: &str) -> Hit {
            Hit {
                method: method.to_owned(),
                path: path.to_owned(),
                query: Vec::new(),
                body: Some(body),
                caller: Some(caller.to_owned()),
            }
        }

        #[test]
        fn a_call_passes_when_its_status_and_the_logged_request_agree() {
            assert_eq!(
                reasons(
                    REVIEW,
                    "HTTP 201\n{\"id\":9}",
                    Some(&[logged(
                        "POST",
                        "/api/reviews",
                        json!({ "rating": "integer" }),
                        "anonymous"
                    )])
                ),
                Vec::<String>::new()
            );
        }

        #[test]
        fn a_status_other_than_the_keys_is_a_reason() {
            assert_eq!(
                reasons(
                    r#"{ "method": "GET", "path": "/api/products", "status": 200 }"#,
                    "HTTP 404\n{\"error\":\"not_found\"}",
                    Some(&[hit("GET", "/api/products", "")]),
                ),
                ["status 404 not 200"]
            );
        }

        #[test]
        fn any_success_passes_when_the_key_names_no_status() {
            assert_eq!(reasons(LIST, "HTTP 204\n", None), Vec::<String>::new());
        }

        #[test]
        fn a_status_that_is_no_success_is_a_reason() {
            assert_eq!(
                reasons(LIST, "HTTP 401\n{\"error\":\"unauthenticated\"}", None),
                ["status 401 is no success"]
            );
        }

        #[test]
        fn a_missing_key_of_the_answer_is_a_reason() {
            assert_eq!(
                reasons(
                    r#"{ "method": "GET", "path": "/api/products", "keys": ["items", "next"] }"#,
                    "HTTP 200\n{\"items\":[]}",
                    None,
                ),
                ["the answer has no next"]
            );
        }

        #[test]
        fn an_answer_that_is_not_json_is_a_reason() {
            assert_eq!(
                reasons(
                    r#"{ "method": "GET", "path": "/api/products", "keys": ["items"] }"#,
                    "HTTP 200\n<html>not here</html>",
                    None,
                ),
                ["the answer is not JSON"]
            );
        }

        #[test]
        fn a_call_the_copy_did_not_log_is_a_reason() {
            assert_eq!(
                reasons(
                    LIST,
                    "HTTP 200\n{\"items\":[]}",
                    Some(&[hit("GET", "/api/other", "")])
                ),
                ["the copy did not log GET /api/products. It logged GET /api/other."]
            );
        }

        #[test]
        fn a_body_of_another_shape_is_a_reason() {
            let sent = json!({ "rating": "integer" });
            assert_eq!(
                reasons(
                    REVIEW,
                    "HTTP 201\n{}",
                    Some(&[logged(
                        "POST",
                        "/api/reviews",
                        json!({ "rating": "string" }),
                        "anonymous"
                    )])
                ),
                [format!(
                    "the copy received the body {{\"rating\":\"string\"}} and not {sent}"
                )]
            );
        }

        #[test]
        fn a_call_the_copy_took_as_another_role_is_a_reason() {
            let role = r#"{ "method": "POST", "path": "/api/reviews", "auth": "user", "example": { "rating": 5 } }"#;
            assert_eq!(
                reasons(
                    role,
                    "HTTP 201\n{}",
                    Some(&[logged(
                        "POST",
                        "/api/reviews",
                        json!({ "rating": "integer" }),
                        "anonymous"
                    )])
                ),
                ["the copy took the call as anonymous"]
            );
        }

        #[test]
        fn a_call_the_copy_took_as_the_account_of_its_role_passes() {
            let role = r#"{ "method": "POST", "path": "/api/reviews", "auth": "user", "example": { "rating": 5 } }"#;
            assert_eq!(
                reasons(
                    role,
                    "HTTP 201\n{}",
                    Some(&[logged(
                        "POST",
                        "/api/reviews",
                        json!({ "rating": "integer" }),
                        "demo@example.test"
                    )])
                ),
                Vec::<String>::new()
            );
        }

        #[test]
        fn a_query_spelled_another_way_is_the_same_request() {
            let catalog = r#"{
              "baseUrl": "http://127.0.0.1:8200",
              "endpoints": [
                { "command": { "name": "get-api-search", "method": "GET", "path": "/api/search", "params": {},
                    "query": { "q": { "kind": "string", "required": true } } } }
              ]
            }"#;
            let (key, bundle) = (key(SHOP), bundle(catalog));
            let endpoint: Endpoint = serde_json::from_str(
                r#"{ "method": "GET", "path": "/api/search", "example": { "q": "lamp light" } }"#,
            )
            .expect("an endpoint");
            let session = Session::new(&key, &bundle);
            let plan = Plan::of(&session, &endpoint, &endpoint.example).expect("a plan");
            let hits = [hit("GET", "/api/search", "?q=lamp%20light")];
            assert_eq!(
                Outcome::checked(
                    &plan,
                    &endpoint,
                    key.account_of(endpoint.role()),
                    replied("HTTP 200\n{}", &hits),
                )
                .reasons,
                Vec::<String>::new()
            );
        }
    }

    mod pass {
        use super::*;

        /// One pass over `key` and `export` where every call is answered by `answer`.
        fn run(
            key_text: &str,
            export: &str,
            answer: impl Fn(&str) -> Replied,
        ) -> (Vec<Asked>, BTreeMap<String, Outcome>) {
            let (key, bundle) = (key(key_text), bundle(export));
            let mut asked = Vec::new();
            let outcomes = pass(
                &mut |_endpoint: &Endpoint, role: Option<&str>, plan: Plan| {
                    asked.push((plan.command.clone(), role.map(str::to_owned), plan.flags()));
                    Ok(answer(&plan.command))
                },
                &mut Session::new(&key, &bundle),
            )
            .expect("the pass runs");
            (asked, outcomes)
        }

        /// What the copy answers each command of `EXPORT`.
        fn copy(command: &str) -> Replied {
            match command {
                "post-api-auth-login" => replied(
                    "HTTP 200\n{\"accessToken\":\"t1\",\"csrf\":\"c1\"}",
                    &[hit("POST", "/api/auth/login", "")],
                ),
                "get-api-products" => replied(
                    "HTTP 200\n{\"items\":[{\"sku\":\"L-1\"}]}",
                    &[hit("GET", "/api/products", "")],
                ),
                "get-api-products-id0" => replied(
                    "HTTP 200\n{\"sku\":\"L-1\"}",
                    &[hit("GET", "/api/products/L-1", "")],
                ),
                _ => replied("HTTP 201\n{\"id\":9}", &[hit("POST", "/api/reviews", "")]),
            }
        }

        /// The command and the role of each call.
        fn calls(asked: &[Asked]) -> Vec<(&str, Option<&str>)> {
            asked
                .iter()
                .map(|(command, role, _)| (command.as_str(), role.as_deref()))
                .collect()
        }

        #[test]
        fn the_sign_ins_run_first_and_the_calls_of_a_role_carry_its_role() {
            let (asked, outcomes) = run(SHOP, EXPORT, copy);
            assert_eq!(
                calls(&asked),
                [
                    ("post-api-auth-login", Some("user")),
                    ("get-api-products", None),
                    ("get-api-products-id0", None),
                    ("post-api-reviews", Some("user")),
                ]
            );
            // The sign-in goes with the account of the key, the calls with the key's examples.
            let text = |flags: &[(String, String)]| -> Vec<(String, String)> { flags.to_vec() };
            assert_eq!(
                (text(&asked[0].2), text(&asked[2].2), text(&asked[3].2),),
                (
                    // The flags of a sign-in come in the order of the key's map.
                    vec![
                        ("password".to_owned(), "demo-pass".to_owned()),
                        ("user".to_owned(), "demo@example.test".to_owned())
                    ],
                    vec![("id0".to_owned(), "L-1".to_owned())],
                    vec![("rating".to_owned(), "5".to_owned())]
                )
            );
            assert_eq!(outcomes["POST /api/reviews"].reasons, Vec::<String>::new());
        }

        #[test]
        fn each_role_signs_in_and_its_calls_carry_its_role() {
            let (asked, _) = run(ROLES, EXPORT, copy);
            assert_eq!(
                calls(&asked),
                [
                    ("post-api-auth-login", Some("admin")),
                    ("post-api-auth-login", Some("editor")),
                    ("get-api-products", Some("admin")),
                    ("post-api-reviews", Some("editor")),
                ]
            );
        }

        #[test]
        fn a_failed_sign_in_is_said_before_what_the_calls_that_need_it_came_to() {
            let (_, outcomes) = run(SHOP, EXPORT, |command| match command {
                "post-api-auth-login" => replied(
                    "HTTP 401\n{\"error\":\"bad_password\"}",
                    &[hit("POST", "/api/auth/login", "")],
                ),
                other => copy(other),
            });
            assert_eq!(
                outcomes["POST /api/reviews"].reasons,
                ["the sign-in for the role user did not pass: status 401 is no success"]
            );
        }

        #[test]
        fn an_endpoint_the_export_has_no_command_for_is_refused_and_the_rest_go_on() {
            let key = key(r#"{
              "url": "http://127.0.0.1:8200/",
              "endpoints": [
                { "method": "DELETE", "path": "/api/reviews/9" },
                { "method": "GET", "path": "/api/products" }
              ]
            }"#);
            let bundle = bundle(EXPORT);
            let mut asked = Vec::new();
            let outcomes = pass(
                &mut |_endpoint: &Endpoint, role: Option<&str>, plan: Plan| {
                    let _ = role;
                    asked.push(plan.command.clone());
                    Ok(copy(&plan.command))
                },
                &mut Session::new(&key, &bundle),
            )
            .expect("the pass runs");
            assert_eq!(
                (
                    asked,
                    outcomes["DELETE /api/reviews/9"].command.as_str(),
                    outcomes["DELETE /api/reviews/9"].reasons.clone(),
                ),
                (
                    vec!["get-api-products".to_owned()],
                    "-",
                    vec!["no command of the export is this endpoint".to_owned()]
                )
            );
        }
    }

    mod folders {
        use super::*;

        /// An export folder under a folder of `name`'s own, with the four files
        /// of an export in it.
        fn exported(name: &str) -> (PathBuf, PathBuf) {
            let root = crate::scratch_root().join(format!("export-folders-{name}"));
            let _ = fs::remove_dir_all(&root);
            let exported = root.join("rever-api-a-test-2026-12-12");
            fs::create_dir_all(&exported).expect("an export folder");
            for name in ["api.json", "api.curl.sh", "mcp.json", "README.md"] {
                fs::write(exported.join(name), name).expect("a file");
            }
            (root, exported)
        }

        #[test]
        fn each_role_gets_a_copy_of_the_export_once_and_its_calls_run_with_it() {
            let (root, exported) = exported("roles");
            let roles = ["user", "admin", "user"].map(String::from).into_iter();
            let folders = Folders::for_roles(&exported, roles).expect("copies");
            let copied = fs::read_to_string(root.join("rever-api-a-test-2026-12-12-user/api.json"))
                .expect("the copy is there");
            let _ = fs::remove_dir_all(&root);
            assert_eq!(
                (
                    folders.api_json(None),
                    folders.api_json(Some("ghost")),
                    folders.api_json(Some("admin")),
                    folders.roles.len(),
                    copied,
                ),
                (
                    exported.join("api.json"),
                    exported.join("api.json"),
                    root.join("rever-api-a-test-2026-12-12-admin/api.json"),
                    2,
                    "api.json".to_owned(),
                )
            );
        }

        #[test]
        fn a_sign_in_a_folder_keeps_is_not_copied() {
            let (root, exported) = exported("kept");
            fs::write(exported.join("sign-in.json"), "{}").expect("a kept sign-in");
            let folders = Folders::for_roles(&exported, ["user"].map(String::from).into_iter())
                .expect("copies");
            let copied = root.join("rever-api-a-test-2026-12-12-user/sign-in.json");
            let _ = fs::remove_dir_all(&root);
            assert_eq!((copied.exists(), folders.roles.len()), (false, 1));
        }

        #[test]
        fn an_export_without_a_file_cannot_be_copied() {
            let (root, exported) = exported("nocopy");
            fs::remove_file(exported.join("api.json")).expect("removes the bundle");
            let error = Folders::for_roles(&exported, ["user"].map(String::from).into_iter())
                .expect_err("no bundle");
            let _ = fs::remove_dir_all(&root);
            assert!(
                error.ends_with(
                    "rever-api-a-test-2026-12-12/api.json: No such file or directory (os error 2)"
                ),
                "{error}"
            );
        }
    }

    mod hit {
        use super::*;

        #[test]
        fn a_json_line_of_a_copy_reads_its_query_body_shape_and_caller() {
            assert_eq!(
                Hit::parse(
                    r#"{"t":1,"method":"POST","path":"/api/reviews","query":{"draft":"true"},"body":{"rating":"integer","text":"string"},"status":201,"caller":"user"}"#
                ),
                Some(Hit {
                    method: "POST".to_owned(),
                    path: "/api/reviews".to_owned(),
                    query: vec![("draft".to_owned(), "true".to_owned())],
                    body: Some(json!({ "rating": "integer", "text": "string" })),
                    caller: Some("user".to_owned()),
                })
            );
        }

        #[test]
        fn a_line_of_the_old_harness_reads_its_time_method_and_target() {
            assert_eq!(
                Hit::parse("2026-12-11T10:06:15 GET /api/lookup?term=lamp&page=1"),
                Some(Hit {
                    method: "GET".to_owned(),
                    path: "/api/lookup".to_owned(),
                    query: vec![
                        ("term".to_owned(), "lamp".to_owned()),
                        ("page".to_owned(), "1".to_owned())
                    ],
                    body: None,
                    caller: None,
                })
            );
        }

        #[test]
        fn a_line_of_a_copy_reads_its_status_account_and_body_shape() {
            let line = r#"2026-12-11T09:30:02.123Z POST /api/cart/items?source=list 201 demo@example.test {"sku":"string","qty":"integer"}"#;
            assert_eq!(
                Hit::parse(line),
                Some(Hit {
                    method: "POST".to_owned(),
                    path: "/api/cart/items".to_owned(),
                    query: vec![("source".to_owned(), "list".to_owned())],
                    body: Some(json!({ "sku": "string", "qty": "integer" })),
                    caller: Some("demo@example.test".to_owned()),
                })
            );
        }

        #[test]
        fn a_line_of_a_copy_without_a_json_body_reads_no_body() {
            let hit = Hit::parse(
                "2026-12-11T09:30:02.123Z GET /api/products?category=kitchen 200 anonymous null",
            )
            .expect("a hit");
            assert_eq!(
                (
                    hit.body.clone(),
                    hit.caller.as_deref(),
                    hit.target().as_str()
                ),
                (
                    None,
                    Some("anonymous"),
                    "GET /api/products?category=kitchen"
                )
            );
        }

        #[test]
        fn a_line_with_no_time_reads_too() {
            let hit = Hit::parse("POST /graphql").expect("a hit");
            assert_eq!(
                (hit.method.as_str(), hit.target().as_str()),
                ("POST", "POST /graphql")
            );
        }

        #[test]
        fn a_line_that_is_no_hit_is_none() {
            assert_eq!(Hit::parse("{ not json"), None);
            assert_eq!(Hit::parse(""), None);
            assert_eq!(Hit::parse("2026-12-11T10:06:15 GET"), None);
        }
    }

    mod helpers {
        use super::*;

        #[test]
        fn the_shape_is_the_type_of_each_field_and_an_arrays_first_item() {
            assert_eq!(
                shape(
                    &json!({ "rating": 5, "price": 1.5, "text": "x", "ok": true, "none": null, "items": [1, 2] })
                ),
                json!({ "rating": "integer", "price": "number", "text": "string", "ok": "boolean", "none": "null", "items": ["integer"] })
            );
        }

        #[test]
        fn percent_escapes_read_as_their_text() {
            assert_eq!(
                (
                    decode("a%20b%2Fc").as_str(),
                    decode("lamp").as_str(),
                    decode("100%").as_str(),
                    decode("%E1%84%80").as_str()
                ),
                ("a b/c", "lamp", "100%", "ᄀ")
            );
        }

        #[test]
        fn a_field_is_found_deeper_in_an_earlier_answer() {
            let answer =
                json!({ "items": [{ "sku": "L-1", "stock": { "qty": 3 } }], "next": "c9" });
            assert_eq!(
                (
                    field(&answer, "sku"),
                    field(&answer, "qty"),
                    field(&answer, "next"),
                    field(&answer, "name"),
                ),
                (
                    Some("L-1".to_owned()),
                    Some("3".to_owned()),
                    Some("c9".to_owned()),
                    None
                )
            );
        }

        #[test]
        fn a_request_line_is_written_method_path_and_query() {
            assert_eq!(
                (
                    target(
                        "GET",
                        "/api/products",
                        &[("category".to_owned(), "lamp".to_owned())]
                    )
                    .as_str(),
                    target("POST", "/api/reviews", &[]).as_str(),
                ),
                ("GET /api/products?category=lamp", "POST /api/reviews")
            );
        }
    }

    mod copy {
        use super::*;

        #[test]
        fn a_port_nobody_listens_on_is_the_check_s_to_start_and_a_copy_that_stands_is_used() {
            assert_eq!(
                (copy_to_use(false), copy_to_use(true)),
                (Copy::Start, Copy::Use)
            );
        }

        #[test]
        fn the_site_of_a_run_is_what_follows_its_time_stamp() {
            assert_eq!(
                (
                    site_of(Path::new("/runs/20261212-001924-shop")).as_str(),
                    site_of(Path::new("20261212-003245-harness-8120")).as_str(),
                    site_of(Path::new("my-capture")).as_str(),
                ),
                ("shop", "harness-8120", "my-capture")
            );
        }

        #[test]
        fn the_check_takes_the_copy_of_its_run_so_that_a_scan_waits_for_it() {
            let e2e = crate::scratch_root().join(format!("export-copy-{}", std::process::id()));
            let lock = hold_copy(
                &e2e,
                Path::new("/runs/20261212-001924-shop"),
                Duration::ZERO,
            )
            .expect("taken");
            let holder = e2e.join("locks/shop.lock/pid");
            assert_eq!(
                fs::read_to_string(&holder).expect("the holder"),
                std::process::id().to_string()
            );
            drop(lock);
            assert!(!e2e.join("locks/shop.lock").exists());
        }
    }

    mod score {
        use super::*;

        /// A program folder of this test's own: `<e2e>/runs/<run>/score.json` and a
        /// scoreboard with the run's line and another one.
        fn program() -> (PathBuf, PathBuf) {
            let e2e = crate::scratch_root().join(format!("export-record-{}", std::process::id()));
            let run = e2e.join("runs/20261212-010203-shop");
            let _ = fs::remove_dir_all(&e2e);
            fs::create_dir_all(&run).expect("a run folder");
            let line = r#"{"run":"20261212-010203-shop","export":{"cli":null,"mcp":null}}"#;
            fs::write(run.join("score.json"), line).expect("a score");
            let other = r#"{"run":"other","export":{"cli":"1/2","mcp":null}}"#;
            fs::write(e2e.join("scoreboard.jsonl"), format!("{line}\n{other}\n"))
                .expect("a scoreboard");
            (e2e, run)
        }

        fn seven_of_26() -> Score {
            Score {
                cli: Count { ok: 7, total: 26 },
                mcp: Count { ok: 7, total: 26 },
                ..Score::default()
            }
        }

        #[test]
        fn the_two_numbers_land_on_the_line_of_the_run_and_in_its_score() {
            let (e2e, run) = program();
            record(&run, &seven_of_26()).expect("records");
            let score: Value =
                serde_json::from_str(&fs::read_to_string(run.join("score.json")).expect("reads"))
                    .expect("JSON");
            let lines: Vec<Value> = fs::read_to_string(e2e.join("scoreboard.jsonl"))
                .expect("reads")
                .lines()
                .map(|line| serde_json::from_str(line).expect("JSON"))
                .collect();
            let _ = fs::remove_dir_all(&e2e);
            assert_eq!(
                (
                    score["export"].clone(),
                    lines[0]["export"].clone(),
                    lines[1]["export"].clone(),
                ),
                (
                    json!({ "cli": "7/26", "mcp": "7/26" }),
                    json!({ "cli": "7/26", "mcp": "7/26" }),
                    json!({ "cli": "1/2", "mcp": null }),
                )
            );
        }

        #[test]
        fn a_folder_that_is_no_run_of_the_program_records_nothing() {
            let error = record(Path::new("/no/such/run"), &seven_of_26()).expect_err("no run");
            assert_eq!(error, "/no/such/run is not a run folder of the program");
        }

        #[test]
        fn the_two_lines_are_what_export_score_takes() {
            let key = key(SHOP);
            let mut score = Score::default();
            let passed = Outcome {
                command: "get-api-products".to_owned(),
                answer: Answer::default(),
                reasons: Vec::new(),
            };
            let refused = Outcome::refused(
                "-".to_owned(),
                "no command of the export is this endpoint".to_owned(),
            );
            score.push(&key.endpoints[1], &passed, Runner::Cli);
            score.push(&key.endpoints[2], &refused, Runner::Cli);
            score.push(&key.endpoints[1], &refused, Runner::Mcp);
            score.push(&key.endpoints[2], &refused, Runner::Mcp);
            assert_eq!(score.lines(), "cli 1/2\nmcp 0/2");
            assert_eq!(
                score.failures(),
                [
                    "GET /api/products mcp: no command of the export is this endpoint",
                    "GET /api/products/{sku} cli: no command of the export is this endpoint",
                    "GET /api/products/{sku} mcp: no command of the export is this endpoint",
                ]
            );
            assert!(score.summary().contains("\n  GET /api/products GET /api/products  [get-api-products]  cli ok  mcp no command of the export is this endpoint"));
        }
    }
}
