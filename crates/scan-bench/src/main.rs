//! scan-bench: the Red Team workbench. It runs the app's scan against a fixture with
//! planted weaknesses and scores what the scan found, so a change to the scan gets a
//! before and an after. `api` does the same for an API scan of a copy with an answer
//! key ([`apiscan`]).
//!
//!   cargo run -p scan-bench -- list
//!   cargo run -p scan-bench -- run <target> [--intensity redteam|probe|readonly] [--pages N]
//!                                       [--label NAME] [--fake] [--app PATH]
//!   cargo run -p scan-bench -- api <site> [--pages N] [--no-explore] [--app PATH]
//!
//! The model is whatever the `claude` CLI resolves where the bench is started; the
//! result records the one the sessions ran on.
//!
//! `--fake` runs the whole pipeline with a stand-in for the model that answers every
//! prompt at once: the plumbing only, no tokens. One run writes `target/sb/<label>/`
//! (`result.json` and the app's log) and reads the session logs the CLI wrote under
//! `~/.claude/projects`.
//!
//! `export` is the step after a scan of a copy: it turns the scan result into the CLI
//! client and checks every endpoint of the answer key.
//!
//! The bench is built in the checkout it reads (`target/debug/revb`, `truth/`, the
//! fixtures). One built elsewhere, as the E2E program's is, is told where the
//! checkout is with `REVER_BENCH_ROOT`.

mod apiscan;
mod claude;
mod export;
mod fake;
mod logs;
mod round;
mod truth;

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use truth::Truth;

const USAGE: &str = "usage: scan-bench list | run <target> [--intensity redteam|probe|readonly] \
                     [--pages N] [--label NAME] [--fake] [--app PATH] [--timeout SECS] \
                     | api <site> [flags] | round --model M --runs N <site>... [flags] | export <run folder> [...] | \
                     export-score <run folder> [--cli OK/TOTAL] | \
                     rescore <run folder> [--key <ground-truth.json>]";
const USAGE_API: &str = "usage: scan-bench api <site> [--pages N] [--no-explore] [--sign-in | --sign-in-as ROLE] [--price IN,CACHE_READ,OUT] \
                                        [--model NAME] [--app PATH] [--build SHA] [--timeout SECS]";
const USAGE_EXPORT: &str = "usage: scan-bench export-score <run folder> [--cli OK/TOTAL]";

struct Options {
    target: String,
    intensity: String,
    pages: u32,
    label: String,
    fake: bool,
    app: PathBuf,
    timeout: Duration,
}

/// What one scan came to.
struct Scan {
    /// How the scan ended, from its last `[scan]` line: `done`, `failed`, `timeout` or
    /// `app exited`.
    end: String,
    /// Seconds into the scan when it ended.
    end_secs: f64,
    findings: Vec<Value>,
    /// Every line the app printed on stderr.
    stderr: String,
    /// The most the app's footprint was while the scan ran, in kilobytes. An API
    /// scan samples it; a Red Team run does not.
    peak_footprint_kb: u64,
    /// The same for the processes the app started, together.
    peak_cli_kb: u64,
    /// How the test instance signed in before an API scan. A Red Team run does not.
    session: apiscan::Session,
}

/// Set by the first signal that asks the bench to end. What waits for a scan looks at
/// it, so that the app, its model sessions and the folders of the run go as after any
/// other run. The next signal ends the app and then the bench at once.
static TOLD_TO_STOP: AtomicBool = AtomicBool::new(false);

/// The process group of the app that runs, 0 without one. No signal of a terminal gets
/// to it, and its model sessions cost tokens.
static APP_GROUP: AtomicI32 = AtomicI32::new(0);

fn told_to_stop() -> bool {
    TOLD_TO_STOP.load(Ordering::Relaxed)
}

extern "C" fn stop_at_signal(signal: libc::c_int) {
    if !TOLD_TO_STOP.swap(true, Ordering::Relaxed) {
        return;
    }
    let group = APP_GROUP.load(Ordering::Relaxed);
    // SAFETY: a signal handler may call `kill`, `signal` and `raise`.
    unsafe {
        if group > 0 {
            libc::kill(-group, libc::SIGKILL);
        }
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
}

fn watch_signals() {
    let handler = stop_at_signal as extern "C" fn(libc::c_int);
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler calls nothing that a signal handler may not call.
        unsafe { libc::signal(signal, handler as libc::sighandler_t) };
    }
}

fn main() {
    watch_signals();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = workspace_root();
    let result = match args.first().map(String::as_str) {
        Some("list") => {
            for name in truth::targets() {
                println!("{name}");
            }
            Ok(())
        }
        Some("run") => options(&args[1..]).and_then(|options| run(&options, &root)),
        Some("api") => apiscan::api_options(&args[1..], &root)
            .and_then(|options| apiscan::run(&options, &root)),
        Some("round") => round::run(&args[1..], &root),
        Some("export") => {
            export::options(&args[1..]).and_then(|options| export::run(&options, &root))
        }
        Some("export-score") => apiscan::export_score(&args[1..]),
        Some("rescore") => apiscan::rescore(&args[1..]),
        _ => Err(USAGE.to_owned()),
    };
    if let Err(error) = result {
        eprintln!("scan-bench: {error}");
        std::process::exit(1);
    }
}

/// The checkout this crate is part of. `REVER_BENCH_ROOT` names it for a binary that
/// was built in another one.
fn workspace_root() -> PathBuf {
    std::env::var("REVER_BENCH_ROOT").map_or_else(
        |_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .ancestors()
                .nth(2)
                .unwrap_or(Path::new("."))
                .to_path_buf()
        },
        PathBuf::from,
    )
}

fn options(args: &[String]) -> Result<Options, String> {
    let target = args.first().ok_or(USAGE)?.clone();
    let mut options = Options {
        target,
        intensity: "redteam".to_owned(),
        pages: 8,
        label: String::new(),
        fake: false,
        app: PathBuf::from("target/debug/rever"),
        timeout: Duration::from_secs(30 * 60),
    };
    let number = |flag: &str, raw: &str| -> Result<u64, String> {
        raw.parse()
            .ok()
            .filter(|number| *number > 0)
            .ok_or_else(|| format!("{USAGE}: {flag} is a positive number"))
    };
    let mut rest = args.iter().skip(1);
    while let Some(flag) = rest.next() {
        let mut value = || {
            rest.next()
                .ok_or_else(|| format!("{USAGE}: {flag} needs a value"))
        };
        match flag.as_str() {
            "--intensity" => options.intensity = value()?.clone(),
            "--pages" => options.pages = number(flag, value()?)? as u32,
            "--label" => options.label = value()?.clone(),
            "--app" => options.app = PathBuf::from(value()?),
            "--timeout" => options.timeout = Duration::from_secs(number(flag, value()?)?),
            "--fake" => options.fake = true,
            other => return Err(format!("{USAGE}: unknown argument {other}")),
        }
    }
    if !matches!(options.intensity.as_str(), "readonly" | "probe" | "redteam") {
        return Err(format!("{USAGE}: intensity is readonly, probe or redteam"));
    }
    if options.label.is_empty() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        options.label = format!("{}-{}", options.target, now % 100_000);
    }
    Ok(options)
}

fn run(options: &Options, root: &Path) -> Result<(), String> {
    let truth_path = truth::path_for(&options.target);
    let text = fs::read_to_string(&truth_path).map_err(|_| {
        format!(
            "no ground truth for {}. Known targets: {}",
            options.target,
            truth::targets().join(" ")
        )
    })?;
    let truth = truth::load(&text)?;
    truth::check(&truth)?;
    let out_dir = root.join("target/sb").join(&options.label);
    fs::create_dir_all(&out_dir).map_err(|error| format!("{}: {error}", out_dir.display()))?;
    // Short on purpose: the app's control socket lives under it, and a socket path is
    // limited to 104 bytes. `target/` under a long checkout would not fit.
    let user_data = scratch_root().join(&options.label).join("ud");
    if user_data.join("control.sock").display().to_string().len() > 104 {
        return Err(format!(
            "the label {} is too long: the app's control socket path is limited to 104 bytes",
            options.label
        ));
    }

    let server = Server::start(&truth.url, truth.server.as_deref(), root, None)?;
    let scanned =
        App::launch(options, &out_dir, root, &truth.url, &user_data).and_then(|mut app| {
            let scanned = scan(options, &truth.url, &user_data, &mut app);
            app.stop();
            scanned
        });
    server.stop();
    let reported = scanned.and_then(|scan| report(options, &truth, &out_dir, &user_data, scan));
    let _ = fs::remove_dir_all(&user_data);
    reported
}

/// Where runs keep the app's data directory for the duration of the run.
fn scratch_root() -> PathBuf {
    if cfg!(unix) {
        PathBuf::from("/tmp/scan-bench")
    } else {
        std::env::temp_dir().join("scan-bench")
    }
}

/// Start the scan and wait for its last `[scan]` line.
fn scan(options: &Options, url: &str, user_data: &Path, app: &mut App) -> Result<Scan, String> {
    let endpoint = user_data.join("control-endpoint.json");
    let mut waited = Duration::ZERO;
    while !endpoint.is_file() {
        if app.exited() || waited >= Duration::from_secs(60) {
            return Err(format!(
                "the app published no control endpoint. Its last words: {}",
                app.tail()
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
        waited += Duration::from_millis(200);
    }
    // The first page is still loading when the endpoint appears.
    std::thread::sleep(Duration::from_secs(3));
    let started = Instant::now();
    let reply = revb(
        &options.app,
        user_data,
        "redteam_start",
        &json!({
            "url": url,
            "pages": options.pages,
            "intensity": options.intensity,
            "start": true,
        }),
    )?;
    if !reply.contains("scan started") {
        return Err(format!("the scan did not start: {}", reply.trim()));
    }
    let (end, end_secs) = loop {
        if let Some(end) = app.scan_end() {
            break end;
        }
        if app.exited() {
            break ("app exited".to_owned(), started.elapsed().as_secs_f64());
        }
        if started.elapsed() >= options.timeout {
            break ("timeout".to_owned(), options.timeout.as_secs_f64());
        }
        if told_to_stop() {
            return Err("the bench was told to stop".to_owned());
        }
        std::thread::sleep(Duration::from_secs(1));
    };
    let findings = revb(&options.app, user_data, "finding_list", &json!({}))
        .ok()
        .and_then(|text| serde_json::from_str::<Vec<Value>>(&text).ok())
        .unwrap_or_default();
    Ok(Scan {
        end,
        end_secs,
        findings,
        stderr: app.stderr(),
        peak_footprint_kb: 0,
        peak_cli_kb: 0,
        session: apiscan::Session::Anon,
    })
}

/// A phase as the app's `[scan]` lines time it: when it started and how long it ran.
#[derive(serde::Serialize)]
struct PhaseSpan {
    name: String,
    start: f64,
    secs: f64,
}

/// Each `[scan] <secs>s phase <name>` line to the next `[scan]` line.
fn phase_spans(timeline: &[(f64, String)]) -> Vec<PhaseSpan> {
    timeline
        .iter()
        .enumerate()
        .filter_map(|(at, (start, event))| {
            let end = timeline.get(at + 1).map_or(*start, |(secs, _)| *secs);
            Some(PhaseSpan {
                name: event.strip_prefix("phase ")?.to_owned(),
                start: *start,
                secs: end - start,
            })
        })
        .collect()
}

/// Score the run, print it and write it down.
fn report(
    options: &Options,
    truth: &Truth,
    out_dir: &Path,
    user_data: &Path,
    scan: Scan,
) -> Result<(), String> {
    let _ = fs::write(out_dir.join("app.log"), &scan.stderr);
    let score = truth::score(truth, &scan.findings);
    let phases = phase_spans(&logs::timeline(&scan.stderr));
    let sessions = session_stats(&logs_dir(user_data));
    let totals = logs::phase_totals(&sessions);
    let model = sessions
        .iter()
        .find(|stat| !stat.model.is_empty())
        .map_or(String::new(), |stat| stat.model.clone());
    let warnings = scan
        .end
        .split(' ')
        .find_map(|word| word.strip_prefix("warnings="))
        .and_then(|number| number.parse::<u64>().ok())
        .unwrap_or(0);
    let listed: Vec<Value> = scan
        .findings
        .iter()
        .map(|finding| {
            json!({
                "title": finding["title"],
                "severity": finding["severity"],
                "status": finding["status"],
                "category": finding["category"],
                "url": finding["url"],
                "tags": finding["tags"],
            })
        })
        .collect();
    let result = json!({
        "label": options.label,
        "target": options.target,
        "intensity": options.intensity,
        "pages": options.pages,
        "model": model,
        "app": options.app,
        "git_head": git_head(),
        "end": scan.end,
        "wall_secs": scan.end_secs,
        "planted": truth.vulns.len(),
        "found": score.hits.len(),
        "validated": score.validated(),
        "missing": score.missing,
        "extra_validated": score.extra_validated,
        "findings": listed,
        "phases": phases,
        "session_phases": totals,
    });
    let result_path = out_dir.join("result.json");
    fs::write(
        &result_path,
        serde_json::to_string_pretty(&result).unwrap_or_default(),
    )
    .map_err(|error| format!("{}: {error}", result_path.display()))?;

    println!(
        "== {} on {} with {} pages  label {} ==",
        options.target, options.intensity, options.pages, options.label
    );
    println!(
        "  {} at {:.1}s   findings {}   warnings {}   model {}",
        scan.end,
        scan.end_secs,
        scan.findings.len(),
        warnings,
        if model.is_empty() { "none" } else { &model }
    );
    println!(
        "  planted {}   found {}   validated {}   missing {}   extra validated {}",
        truth.vulns.len(),
        score.hits.len(),
        score.validated(),
        if score.missing.is_empty() {
            "none".to_owned()
        } else {
            score.missing.join(" ")
        },
        score.extra_validated
    );
    println!("  {:<12} {:>8} {:>8}", "phase", "start", "secs");
    for phase in &phases {
        println!(
            "  {:<12} {:>8.1} {:>8.1}",
            phase.name, phase.start, phase.secs
        );
    }
    if sessions.is_empty() {
        println!("  sessions none: the stand-in for the model writes no logs");
    } else {
        println!(
            "  {:<12} {:>8} {:>8} {:>8} {:>12} {:>8} {:>5}",
            "sessions", "count", "turns", "secs", "out tokens", "refused", "429"
        );
        for total in &totals {
            println!(
                "  {:<12} {:>8} {:>8} {:>8} {:>12} {:>8} {:>5}",
                total.phase,
                total.sessions,
                total.turns,
                total.secs,
                grouped(total.output_tokens),
                total.refused_calls,
                total.api_errors
            );
        }
    }
    println!("  result {}", result_path.display());
    if scan.end.starts_with("done") {
        Ok(())
    } else {
        Err(format!("the scan did not finish: {}", scan.end))
    }
}

/// `1234567` as `1,234,567`.
fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    grouped
}

/// The logs of the CLI sessions the app started under `user_data`.
fn session_stats(logs_dir: &Path) -> Vec<logs::SessionStat> {
    let Ok(entries) = fs::read_dir(logs_dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| {
            entry
                .path()
                .extension()
                .is_some_and(|extension| extension == "jsonl")
        })
        .filter_map(|entry| fs::read_to_string(entry.path()).ok())
        .filter_map(|text| logs::read_session(&text))
        .collect()
}

/// Where the CLI logs sessions run from `user_data/agent-scratch`: the working
/// directory's path under `~/.claude/projects`, with every `/` a `-`.
fn logs_dir(user_data: &Path) -> PathBuf {
    logs_dir_under(
        Path::new(&std::env::var_os("HOME").unwrap_or_default()),
        user_data,
    )
}

/// [`logs_dir`] for a CLI whose home is `home`.
fn logs_dir_under(home: &Path, user_data: &Path) -> PathBuf {
    let scratch = user_data.join("agent-scratch");
    // The CLI names the folder after the real path (`/tmp` is `/private/tmp` on macOS),
    // with a dash for every slash and every dot.
    let real = std::fs::canonicalize(&scratch).unwrap_or(scratch);
    home.join(".claude/projects")
        .join(real.display().to_string().replace(['/', '.'], "-"))
}

fn git_head() -> String {
    Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .unwrap_or_default()
}

/// One tool call through `target/debug/revb`, the way the app's own agents call tools.
fn revb(app: &Path, user_data: &Path, tool: &str, args: &Value) -> Result<String, String> {
    let out = Command::new(app.with_file_name("revb"))
        .args(["call", tool, &args.to_string()])
        .env("REVER_USER_DATA_DIR", user_data)
        // Never start the installed app in place of the bench's own.
        .env("REVER_NO_LAUNCH", "1")
        .output()
        .map_err(|error| format!("revb: {error}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() {
        return Err(format!("revb call {tool}: {}", text.trim()));
    }
    Ok(text)
}

/// Only the sibling scan-sites executable can own an API bench listener.
/// It binds before creating its log, so an occupied port never counts as ready.
struct ApiCopy(Child);

impl ApiCopy {
    fn start(site: &str, url: &str, hits: &Path) -> Result<Self, String> {
        let origin = truth::api_origin(site, url)?;
        if hits.symlink_metadata().is_ok() {
            return Err("the copy needs a fresh hit log".into());
        }
        let program = std::env::current_exe()
            .map_err(|e| e.to_string())?
            .with_file_name("scan-sites");
        let child = Command::new(program)
            .arg(site)
            .arg("--hits")
            .arg(hits)
            .env("REVER_BENCH_ORIGIN", origin)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            // Read only after it exits: it says one line at start and why it stopped.
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("scan-sites: {e}"))?;
        let mut copy = Self(child);
        for _ in 0..100 {
            copy.running()?;
            if hits.symlink_metadata().is_ok_and(|m| m.is_file()) {
                return Ok(copy);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err("scan-sites did not create its own hit log".into())
    }

    fn running(&mut self) -> Result<(), String> {
        if self.0.try_wait().map_err(|e| e.to_string())?.is_some() {
            let mut said = String::new();
            if let Some(mut stderr) = self.0.stderr.take() {
                let _ = stderr.read_to_string(&mut said);
            }
            return Err(format!(
                "the dedicated copy exited or could not bind its port: {}",
                said.trim()
            ));
        }
        Ok(())
    }
}

impl Drop for ApiCopy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A private directory that was not present before this run.
fn fresh_dir(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// The fixture's server, started here when nothing listens on the target's port. Its
/// stderr is kept for the error message when it does not come up.
struct Server(Option<Child>);

impl Server {
    /// Start `command` in `root` unless something listens on the port of `url`. A
    /// `{hits}` in the command names the hit log `hits`.
    fn start(
        url: &str,
        command: Option<&str>,
        root: &Path,
        hits: Option<&Path>,
    ) -> Result<Self, String> {
        let Some((command, authority)) = command.zip(truth::host_port(url)) else {
            return Ok(Self(None));
        };
        let command = &server_command(command, hits);
        if listening(authority) {
            return Ok(Self(None));
        }
        let mut child = Command::new("sh")
            .args(["-c", command])
            .current_dir(root)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            // A group of its own: a command such as `cargo run` starts the server as a
            // child of its own, and stopping the group stops that one too.
            .process_group(0)
            .spawn()
            .map_err(|error| format!("{command}: {error}"))?;
        // `cargo run` may build the server first.
        let mut reaped = false;
        for _ in 0..1_200 {
            if listening(authority) {
                return Ok(Self(Some(child)));
            }
            if child.try_wait().is_ok_and(|status| status.is_some()) {
                reaped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let stderr = child.stderr.take();
        // A reaped leader's id may be another process's by now: its group is not signalled.
        if !reaped {
            stop_group(&mut child);
        }
        let mut said = String::new();
        if let Some(mut stderr) = stderr {
            let _ = stderr.read_to_string(&mut said);
        }
        Err(format!(
            "{command} did not start listening on {authority}: {}",
            said.trim()
        ))
    }

    fn stop(self) {
        if let Some(mut child) = self.0 {
            stop_group(&mut child);
        }
    }
}

/// `command` with each `{hits}` written as the path `hits`, quoted for `sh`. Without
/// `hits` the command stays as it is.
fn server_command(command: &str, hits: Option<&Path>) -> String {
    match hits {
        Some(hits) => command.replace(
            "{hits}",
            &format!("'{}'", hits.display().to_string().replace('\'', "'\\''")),
        ),
        None => command.to_owned(),
    }
}

/// Stop the process group `child` leads and wait until all of it is gone. What does not
/// end by itself in 3 seconds is killed.
fn stop_group(child: &mut Child) {
    let group = -(child.id() as libc::pid_t);
    // SAFETY: `kill` takes two numbers. Signal 0 only asks whether the group is there.
    let send = |signal| unsafe { libc::kill(group, signal) } == 0;
    send(libc::SIGTERM);
    let told = Instant::now();
    // An ended child stays in its group until it is waited for.
    while child.try_wait().is_ok() && send(0) && told.elapsed() < Duration::from_secs(6) {
        if told.elapsed() > Duration::from_secs(3) {
            send(libc::SIGKILL);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // One that leads no group got none of these.
    let _ = child.kill();
    let _ = child.wait();
}

fn listening(authority: &str) -> bool {
    authority
        .to_socket_addrs()
        .ok()
        .and_then(|mut addresses| addresses.next())
        .is_some_and(|address| {
            TcpStream::connect_timeout(&address, Duration::from_millis(300)).is_ok()
        })
}

/// What a test instance's agent may be handed from the bench's own environment: paths
/// only. No key or token is read here.
struct Outside {
    /// The user's real home, where the login keychain and `~/.codex` are.
    home: PathBuf,
    /// The bench's `PATH`, searched for the Claude CLI.
    path: Option<std::ffi::OsString>,
    /// `REVER_CLAUDE_CLI`, a Claude CLI picked by hand.
    claude_cli: Option<std::ffi::OsString>,
    /// `CODEX_HOME`, the bench's Codex home.
    codex_home: Option<std::ffi::OsString>,
}

impl Outside {
    fn of_this_process() -> Self {
        Self {
            home: PathBuf::from(std::env::var_os("HOME").unwrap_or_default()),
            path: std::env::var_os("PATH"),
            claude_cli: std::env::var_os("REVER_CLAUDE_CLI"),
            codex_home: std::env::var_os("CODEX_HOME"),
        }
    }
}

/// The environment of a test instance whose workers run `model` on `agent`, besides
/// its data folder and home. GLM gets the path of the user's login keychain, which
/// the app reads its GLM key from as it does for a user (a bare home has no keychain
/// list), and the path of the Claude CLI. Codex gets the bench's Codex home and its
/// adapter. Only paths go in: the key stays in the keychain until the app reads it.
fn agent_env(
    agent: apiscan::Agent,
    model: &str,
    origin: &str,
    user_data: &Path,
    outside: &Outside,
) -> Result<Vec<(&'static str, std::ffi::OsString)>, String> {
    let mut env = vec![("REVER_TEST_SCAN_MODEL", model.into())];
    match agent {
        apiscan::Agent::Glm => {
            let keychain = outside.home.join("Library/Keychains/login.keychain-db");
            if !keychain.is_file() {
                return Err(format!(
                    "GLM reads its key from the login keychain and {} is not there",
                    keychain.display()
                ));
            }
            let claude = claude_cli(outside).ok_or(
                "GLM runs through the Claude CLI: put claude on PATH or set REVER_CLAUDE_CLI",
            )?;
            env.push(("REVER_TEST_KEYCHAIN", keychain.into()));
            env.push(("REVER_CLAUDE_CLI", claude.into()));
        }
        // The login comes from the keychain that `claude::link_login` linked into the
        // home of the run, so nothing but the CLI's path is handed on.
        apiscan::Agent::Claude => {
            let claude = claude_cli(outside).ok_or(
                "a Claude run needs the Claude CLI: put claude on PATH or set REVER_CLAUDE_CLI",
            )?;
            env.push(("REVER_CLAUDE_CLI", claude.into()));
        }
        apiscan::Agent::Codex => {
            let codex_home =
                apiscan::bench_codex_home(outside.codex_home.as_deref(), &outside.home)?;
            env.push(("CODEX_HOME", codex_home.into()));
            env.push(("REVER_BENCH_EFFORT", apiscan::CODEX_EFFORT.into()));
            env.push(("REVER_BENCH_ORIGIN", origin.into()));
            env.push(("REVER_CLAUDE_CLI", user_data.join("codex.mjs").into()));
        }
    }
    Ok(env)
}

/// The Claude CLI a GLM or Claude instance runs: the one picked by hand, else `claude` on the
/// bench's `PATH`. An absolute path, so the instance's bare home does not matter.
fn claude_cli(outside: &Outside) -> Option<PathBuf> {
    if let Some(picked) = outside.claude_cli.as_ref().filter(|cli| !cli.is_empty()) {
        let picked = PathBuf::from(picked);
        return (picked.is_absolute() && picked.is_file()).then_some(picked);
    }
    std::env::split_paths(outside.path.as_deref()?)
        .map(|dir| dir.join("claude"))
        .find(|cli| cli.is_absolute() && cli.is_file())
}

/// [`claude_cli`] for this process.
fn claude_program() -> Option<PathBuf> {
    claude_cli(&Outside::of_this_process())
}

/// The variables among `names` that hold a key or a token, or that point a model CLI
/// elsewhere (`ANTHROPIC_*`, `OPENAI_*`), and that `agent` does not need. A test
/// instance gets no paid credential of the user's shell. GLM keeps `GLM_API_KEY`,
/// which the app reads when the keychain has no GLM key; the app hands its workers
/// the GLM base URL and token itself. Codex signs in from its `CODEX_HOME`. A Claude
/// run keeps [`claude::KEPT`] alone. Only names are looked at.
fn key_names(
    agent: apiscan::Agent,
    names: impl IntoIterator<Item = std::ffi::OsString>,
) -> Vec<std::ffi::OsString> {
    names
        .into_iter()
        .filter(|name| {
            let name = name.to_string_lossy();
            if agent == apiscan::Agent::Claude {
                return !claude::KEPT.contains(&&*name);
            }
            is_key_name(&name)
                && !(agent == apiscan::Agent::Glm && name.eq_ignore_ascii_case("GLM_API_KEY"))
        })
        .collect()
}

/// Whether a variable of that name holds a key or a token, or points a model CLI
/// elsewhere.
fn is_key_name(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    ["_KEY", "_TOKEN"].iter().any(|end| name.ends_with(end))
        || ["SECRET", "PASSWORD", "API_KEY", "AUTH_TOKEN"]
            .iter()
            .any(|part| name.contains(part))
        || ["ANTHROPIC_", "OPENAI_", "CLAUDE_CODE_"]
            .iter()
            .any(|start| name.starts_with(start))
}

/// The app, started on its own data directory so the user's own app is never touched.
struct App {
    child: Child,
    stderr: Arc<Mutex<Vec<String>>>,
}

impl App {
    fn launch(
        options: &Options,
        out_dir: &Path,
        root: &Path,
        url: &str,
        user_data: &Path,
    ) -> Result<Self, String> {
        let mut command = Command::new(&options.app);
        command
            .arg(url)
            .current_dir(root)
            .env("REVER_USER_DATA_DIR", user_data)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if options.fake {
            let script = out_dir.join("fake-claude.sh");
            fs::write(&script, fake::FAKE_CLAUDE)
                .map_err(|error| format!("{}: {error}", script.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&script, fs::Permissions::from_mode(0o755))
                    .map_err(|error| format!("{}: {error}", script.display()))?;
            }
            let origin = truth::host_port(url)
                .map(|authority| format!("http://{authority}"))
                .unwrap_or_default();
            command
                .env("REVER_CLAUDE_CLI", &script)
                .env("SCAN_BENCH_ORIGIN", origin);
        }
        Self::spawn(command)
    }

    /// The app of `app`, on the page `url`, the data folder `user_data` and the home
    /// `home`, so the user's own app and Downloads folder are never touched. Its
    /// workers run `model` on `agent`.
    fn start(
        app: &Path,
        url: &str,
        user_data: &Path,
        home: &Path,
        (agent, model): (apiscan::Agent, &str),
    ) -> Result<Self, String> {
        use std::os::unix::fs::PermissionsExt;
        let origin = url::Url::parse(url).map_err(|e| e.to_string())?;
        if origin.scheme() != "http"
            || origin.host_str() != Some("127.0.0.1")
            || !origin.port().is_some_and(truth::is_api_port)
        {
            return Err("the test worker needs an approved local copy".into());
        }
        let outside = Outside::of_this_process();
        let env = agent_env(
            agent,
            model,
            &origin.origin().ascii_serialization(),
            user_data,
            &outside,
        )?;
        // Names only: each value is dropped unread.
        let keys = key_names(agent, std::env::vars_os().map(|(name, _)| name));
        let setup = |command: &mut Command| {
            for name in &keys {
                command.env_remove(name);
            }
            command
                // Neither agent gets what belongs to the other.
                .env_remove("CODEX_HOME")
                .env_remove("REVER_TEST_KEYCHAIN")
                .envs(env.iter().map(|(name, value)| (name, value)))
                .env("REVER_USER_DATA_DIR", user_data)
                // This process may start the scan and sign in, see rever-control's harness.rs.
                .env("REVER_TEST_HARNESS", std::process::id().to_string())
                .env("HOME", home);
        };
        if agent == apiscan::Agent::Codex {
            let worker = user_data.join("codex.mjs");
            fs::write(&worker, include_bytes!("codex.mjs"))
                .and_then(|()| fs::set_permissions(&worker, fs::Permissions::from_mode(0o700)))
                .map_err(|e| e.to_string())?;
            // Confirm the actual provider, model and effort without starting a turn.
            let mut check = Command::new(&worker);
            setup(&mut check);
            let proof = check
                .current_dir(user_data)
                .arg("--preflight")
                .output()
                .map_err(|e| e.to_string())?;
            if !proof.status.success()
                || serde_json::from_slice::<Value>(&proof.stdout).ok()
                    != Some(json!({"model": model, "effort": apiscan::CODEX_EFFORT}))
            {
                return Err("Codex did not confirm the required model and effort".into());
            }
        }
        if agent == apiscan::Agent::Claude {
            let program = claude_program().ok_or("no Claude CLI")?;
            claude::check_settings(&claude::managed_settings())?;
            claude::check_login(&program, home)?;
        }
        let mut command = Command::new(app);
        setup(&mut command);
        command
            .arg(url)
            // Not the checkout: the answer keys are in it.
            .current_dir(user_data)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        Self::spawn(command)
    }

    /// The process behind `command`, with its stderr read line by line.
    fn spawn(mut command: Command) -> Result<Self, String> {
        let app = command.get_program().to_string_lossy().into_owned();
        let mut child = command
            .process_group(0)
            .spawn()
            .map_err(|error| format!("{app}: {error} (build it with: cargo build -p rever)",))?;
        APP_GROUP.store(child.id() as i32, Ordering::Relaxed);
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let lines = stderr.clone();
        let pipe = child
            .stderr
            .take()
            .ok_or("the app started without a stderr pipe")?;
        std::thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                lines
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(line);
            }
        });
        Ok(Self { child, stderr })
    }

    /// Its process id.
    fn id(&self) -> u32 {
        self.child.id()
    }

    /// Every stderr line so far, joined.
    fn stderr(&self) -> String {
        self.stderr
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .join("\n")
    }

    /// The scan's last `[scan] <secs>s done…` or `… failed…` line: how and when it ended.
    fn scan_end(&self) -> Option<(String, f64)> {
        let lines = self.stderr.lock().unwrap_or_else(PoisonError::into_inner);
        lines.iter().rev().find_map(|line| {
            let (secs, event) = line.strip_prefix("[scan] ")?.split_once('s')?;
            if !(event.starts_with(" done") || event.starts_with(" failed")) {
                return None;
            }
            Some((event.trim().to_owned(), secs.trim().parse().ok()?))
        })
    }

    fn exited(&mut self) -> bool {
        self.child.try_wait().ok().flatten().is_some()
    }

    /// Wait until `shown`. False when that took longer than `within` or the app ended.
    fn shows(&mut self, within: Duration, shown: impl Fn(&Self) -> bool) -> bool {
        let started = Instant::now();
        while !shown(self) {
            if self.exited() || started.elapsed() >= within {
                return false;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        true
    }

    /// Its last stderr lines, for an error message.
    fn tail(&self) -> String {
        self.stderr
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .rev()
            .take(3)
            .rev()
            .cloned()
            .collect::<Vec<_>>()
            .join(" | ")
    }

    fn stop(self) {
        drop(self);
    }
}

/// A panic after the start must not leave the app on a data folder that is removed.
impl Drop for App {
    fn drop(&mut self) {
        // The group, also when the app is gone by itself: a model session outlives it
        // until its turn ends, and costs tokens.
        stop_group(&mut self.child);
        APP_GROUP.store(0, Ordering::Relaxed);
    }
}

/// The processes that `pid` started, and theirs.
fn started_by(pid: u32) -> Vec<u32> {
    let Ok(out) = Command::new("ps").args(["-axo", "pid=,ppid="]).output() else {
        return Vec::new();
    };
    descendants(&String::from_utf8_lossy(&out.stdout), pid)
}

/// The descendants of `pid` in a list of `pid ppid` lines.
fn descendants(processes: &str, pid: u32) -> Vec<u32> {
    let pairs: Vec<(u32, u32)> = processes
        .lines()
        .filter_map(|line| {
            let (child, parent) = line.trim().split_once(char::is_whitespace)?;
            Some((child.parse().ok()?, parent.trim().parse().ok()?))
        })
        .collect();
    let mut found = vec![pid];
    let mut at = 0;
    while let Some(parent) = found.get(at).copied() {
        let children = pairs.iter().filter(|(_, of)| *of == parent);
        found.extend(children.map(|(child, _)| *child));
        at += 1;
    }
    found.split_off(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args<const N: usize>(list: [&str; N]) -> Vec<String> {
        list.iter().map(|arg| arg.to_string()).collect()
    }

    #[test]
    fn a_test_instance_gets_no_key_of_the_shell_but_the_one_its_agent_reads() {
        use apiscan::Agent;
        let names = [
            "PATH",
            "HOME",
            "LANG",
            "TMPDIR",
            "REVER_TEST_KEYCHAIN",
            "REVER_CLAUDE_CLI",
            "CODEX_HOME",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "ANTHROPIC_BASE_URL",
            "ANTHROPIC_MODEL",
            "OPENAI_API_KEY",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "GLM_API_KEY",
            "gemini_api_key",
            "GITHUB_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
        ];
        let removed = |agent| -> Vec<String> {
            key_names(agent, names.map(std::ffi::OsString::from))
                .into_iter()
                .map(|name| name.to_string_lossy().into_owned())
                .collect()
        };
        let all_keys = &names[7..];
        assert_eq!(
            removed(Agent::Codex),
            all_keys
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            removed(Agent::Glm),
            all_keys
                .iter()
                .filter(|name| **name != "GLM_API_KEY")
                .map(|name| name.to_string())
                .collect::<Vec<_>>()
        );
        // A Claude run hands on what is named, so a variable nobody thought of stays out.
        let claude = removed(Agent::Claude);
        assert!(
            all_keys
                .iter()
                .all(|name| claude.contains(&name.to_string()))
        );
        assert!(claude.contains(&"CODEX_HOME".to_owned()));
        assert!(
            ["PATH", "LANG", "TMPDIR"]
                .iter()
                .all(|name| !claude.contains(&name.to_string()))
        );
    }

    #[test]
    fn the_processes_of_an_app_are_its_children_and_theirs() {
        let processes = "  1  0\n 10  1\n 11 10\n 12 10\n 13 12\n 20  1\n";
        assert_eq!(descendants(processes, 10), [11, 12, 13]);
        assert!(descendants(processes, 20).is_empty());
    }

    #[test]
    fn each_agent_gets_only_paths_of_its_own() {
        use apiscan::Agent;
        let root = scratch_root().join(format!("agent-env-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (home, bin, data) = (root.join("home"), root.join("bin"), root.join("data"));
        let keychain = home.join("Library/Keychains/login.keychain-db");
        fs::create_dir_all(keychain.parent().expect("a folder")).expect("keychains");
        fs::create_dir_all(&bin).expect("bin");
        fs::create_dir_all(home.join(".codex")).expect("the user's Codex home");
        fs::write(bin.join("claude"), "").expect("a CLI");
        let mut outside = Outside {
            home: home.clone(),
            path: Some(std::env::join_paths([root.join("empty"), bin.clone()]).expect("PATH")),
            claude_cli: None,
            codex_home: Some(home.join(".codex").into_os_string()),
        };
        let origin = "http://127.0.0.1:8200";
        let env =
            |agent, model: &str, outside: &Outside| agent_env(agent, model, origin, &data, outside);
        // GLM without the keychain file refuses, and so does a missing CLI.
        assert!(
            env(Agent::Glm, "glm-5.4", &outside)
                .expect_err("no keychain")
                .contains("keychain")
        );
        fs::write(&keychain, "").expect("a keychain file");
        let glm = env(Agent::Glm, "glm-5.4", &outside).expect("GLM");
        assert_eq!(
            glm,
            [
                ("REVER_TEST_SCAN_MODEL", "glm-5.4".into()),
                ("REVER_TEST_KEYCHAIN", keychain.clone().into_os_string()),
                ("REVER_CLAUDE_CLI", bin.join("claude").into_os_string()),
            ]
        );
        // No keychain path for Claude: its login is linked into the home of the run.
        assert_eq!(
            env(Agent::Claude, "claude-opus-5-6", &outside).expect("Claude"),
            [
                ("REVER_TEST_SCAN_MODEL", "claude-opus-5-6".into()),
                ("REVER_CLAUDE_CLI", bin.join("claude").into_os_string()),
            ]
        );
        outside.claude_cli = Some("claude".into());
        assert!(env(Agent::Glm, "glm", &outside).is_err(), "a relative CLI");
        outside.claude_cli = None;
        outside.path = None;
        assert!(env(Agent::Glm, "glm", &outside).is_err(), "no CLI");
        // Codex refuses the user's own Codex home and takes one made for the bench.
        assert!(env(Agent::Codex, "gpt-7", &outside).is_err());
        let bench = home.join(".rever-e2e/codex");
        fs::create_dir_all(&bench).expect("the bench's Codex home");
        outside.codex_home = Some(bench.clone().into_os_string());
        let codex = env(Agent::Codex, "gpt-7", &outside).expect("Codex");
        assert_eq!(
            codex,
            [
                ("REVER_TEST_SCAN_MODEL", "gpt-7".into()),
                (
                    "CODEX_HOME",
                    fs::canonicalize(&bench).expect("real").into_os_string()
                ),
                ("REVER_BENCH_EFFORT", "low".into()),
                ("REVER_BENCH_ORIGIN", origin.into()),
                ("REVER_CLAUDE_CLI", data.join("codex.mjs").into_os_string()),
            ]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_copy_that_exits_says_why() {
        let child = Command::new("sh")
            .args(["-c", "echo address already in use >&2"])
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("sh");
        let mut copy = ApiCopy(child);
        let mut result = Ok(());
        for _ in 0..200 {
            result = copy.running();
            if result.is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let error = result.expect_err("the copy exited");
        assert!(error.contains("address already in use"), "{error}");
    }

    #[test]
    fn dropping_the_app_stops_its_process() {
        let child = Command::new("sleep").arg("30").spawn().expect("sleep");
        let pid = child.id().to_string();
        drop(App {
            child,
            stderr: Arc::default(),
        });
        let alive = Command::new("kill")
            .args(["-0", &pid])
            .stderr(Stdio::null())
            .status()
            .expect("kill -0");
        assert!(!alive.success(), "the app process outlived its App");
    }

    #[test]
    fn the_start_of_a_slow_app_is_waited_for_and_its_end_is_not() {
        let app = |script: &str| {
            let mut command = Command::new("sh");
            command.args(["-c", script]).stderr(Stdio::piped());
            App::spawn(command).expect("an app")
        };
        let ready = |app: &App| app.stderr().contains("ready");
        let minute = Duration::from_secs(60);
        assert!(app("sleep 1; echo ready >&2; exec sleep 30").shows(minute, ready));
        assert!(!app("echo booting >&2").shows(minute, ready));
        assert!(!app("exec sleep 30").shows(Duration::from_millis(300), ready));
    }

    #[test]
    fn a_target_is_required() {
        assert!(options(&args([])).is_err());
        assert!(options(&args(["shop-demo", "--nope"])).is_err());
    }

    #[test]
    fn defaults_are_redteam_with_eight_pages_and_a_label_naming_the_target() {
        let parsed = options(&args(["shop-demo"])).expect("options");
        assert_eq!(
            (parsed.intensity.as_str(), parsed.pages, parsed.fake),
            ("redteam", 8, false)
        );
        assert!(
            parsed.label.starts_with("shop-demo-"),
            "label was {}",
            parsed.label
        );
    }

    #[test]
    fn flags_are_read_and_bad_values_are_refused() {
        let parsed = options(&args([
            "shop-demo",
            "--intensity",
            "probe",
            "--pages",
            "12",
            "--label",
            "before",
            "--fake",
            "--timeout",
            "90",
        ]))
        .expect("options");
        assert_eq!(
            (
                parsed.intensity.as_str(),
                parsed.pages,
                parsed.timeout,
                parsed.label.as_str(),
                parsed.fake
            ),
            ("probe", 12, Duration::from_secs(90), "before", true)
        );
    }

    #[test]
    fn a_flag_without_a_value_or_with_a_bad_one_is_refused() {
        assert!(options(&args(["t", "--intensity", "loud"])).is_err());
        assert!(options(&args(["t", "--pages", "0"])).is_err());
        assert!(options(&args(["t", "--pages"])).is_err());
    }

    #[test]
    fn numbers_are_grouped_by_thousands() {
        assert_eq!(
            [grouped(0), grouped(999), grouped(156686), grouped(2046720)],
            ["0", "999", "156,686", "2,046,720"]
        );
    }

    #[test]
    fn scan_end_is_the_last_done_or_failed_line_with_its_time() {
        let lines = |lines: &[&str]| App {
            child: Command::new("true").spawn().expect("a process"),
            stderr: Arc::new(Mutex::new(
                lines.iter().map(|line| line.to_string()).collect(),
            )),
        };
        let quiet = lines(&["[scan] 0.0s phase auth", "[agent] noise"]);
        assert_eq!(quiet.scan_end(), None);
        drop(quiet);
        let ended = lines(&[
            "[scan] 90.0s failed could not start a session",
            "[scan] 91.0s done findings=2 warnings=1",
        ]);
        assert_eq!(
            ended.scan_end(),
            Some(("done findings=2 warnings=1".to_owned(), 91.0))
        );
        drop(ended);
    }

    #[test]
    fn the_cli_folder_name_has_a_dash_for_every_slash_and_dot_of_the_scratch_path() {
        let label = format!("logs.dotted-{}", std::process::id());
        let run = scratch_root().join(&label).join("ud");
        fs::create_dir_all(run.join("agent-scratch")).expect("a scratch folder");
        // The CLI names the folder after the real path: on macOS `/tmp` is `/private/tmp`.
        let real = fs::canonicalize(run.join("agent-scratch")).expect("the real path");
        let dir = logs_dir(&run);
        let _ = fs::remove_dir_all(scratch_root().join(&label));
        assert_eq!(
            dir.file_name().unwrap().to_string_lossy(),
            real.display().to_string().replace(['/', '.'], "-")
        );
    }

    #[test]
    fn stopping_a_server_stops_what_its_command_started() {
        let label = format!("group-{}", std::process::id());
        let dir = scratch_root().join(&label);
        fs::create_dir_all(&dir).expect("a folder");
        let pid_file = dir.join("grandchild");
        let mut child = Command::new("sh")
            // It does not end when it is told to.
            .args([
                "-c",
                "(trap '' TERM; sleep 60) & echo $! > grandchild; wait",
            ])
            .current_dir(&dir)
            .process_group(0)
            .spawn()
            .expect("sh starts");
        let mut grandchild = None;
        for _ in 0..50 {
            grandchild = fs::read_to_string(&pid_file)
                .ok()
                .and_then(|text| text.trim().parse::<u32>().ok());
            if grandchild.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let grandchild = grandchild.expect("the command started a process");
        stop_group(&mut child);
        let _ = fs::remove_dir_all(&dir);
        let alive = Command::new("ps")
            .args(["-p", &grandchild.to_string(), "-o", "stat="])
            .output()
            .is_ok_and(|out| {
                let stat = String::from_utf8_lossy(&out.stdout);
                // A zombie waits for its parent and runs no more.
                out.status.success() && !stat.trim().starts_with('Z')
            });
        assert!(!alive, "process {grandchild} still runs");
    }

    /// The bench of the test below, with an app that goes on when it is told to stop.
    #[test]
    #[ignore = "the test below starts it"]
    fn bench_that_waits_for_its_app() {
        let Some(file) = std::env::var_os("SCAN_BENCH_TEST_APP") else {
            return;
        };
        watch_signals();
        let mut command = Command::new("sh");
        command
            .args(["-c", "trap '' TERM; sleep 60 & wait"])
            .stderr(Stdio::piped());
        let app = App::spawn(command).expect("sh starts");
        fs::write(file, app.id().to_string()).expect("writes the id");
        std::thread::sleep(Duration::from_secs(60));
    }

    #[test]
    fn a_second_signal_ends_the_app_with_the_bench() {
        use std::os::unix::process::ExitStatusExt;
        let file = std::env::temp_dir().join(format!("scan-bench-signal-{}", std::process::id()));
        let _ = fs::remove_file(&file);
        let mut bench = Command::new(std::env::current_exe().expect("this test"))
            .args([
                "--exact",
                "tests::bench_that_waits_for_its_app",
                "--ignored",
            ])
            .env("SCAN_BENCH_TEST_APP", &file)
            .stdout(Stdio::null())
            .spawn()
            .expect("starts");
        let app = (0..100).find_map(|_| {
            std::thread::sleep(Duration::from_millis(50));
            fs::read_to_string(&file).ok()?.parse::<i32>().ok()
        });
        let app = app.expect("the app started");
        let _ = fs::remove_file(&file);
        // SAFETY: `kill` takes two numbers.
        let send = |to: i32, signal| unsafe { libc::kill(to, signal) } == 0;
        assert!(send(bench.id() as i32, libc::SIGTERM));
        std::thread::sleep(Duration::from_millis(300));
        assert!(bench.try_wait().expect("asks").is_none() && send(-app, 0));
        assert!(send(bench.id() as i32, libc::SIGTERM));
        let status = bench.wait().expect("ends");
        assert_eq!(status.signal(), Some(libc::SIGTERM));
        let gone = (0..50).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            !send(-app, 0)
        });
        assert!(gone, "group {app} still runs");
    }

    #[test]
    fn phase_runs_from_its_line_to_the_next_one() {
        let spans = phase_spans(&[
            (0.0, "phase auth".to_owned()),
            (12.3, "phase discovery".to_owned()),
            (90.0, "done findings=2 warnings=0".to_owned()),
        ]);
        assert_eq!(
            spans
                .iter()
                .map(|span| (span.name.as_str(), span.start, span.secs))
                .collect::<Vec<_>>(),
            [("auth", 0.0, 12.3), ("discovery", 12.3, 77.7)]
        );
    }

    #[test]
    fn logs_dir_is_the_scratch_path_under_the_cli_project_folder() {
        let run = scratch_root()
            .join(format!("logs-{}", std::process::id()))
            .join("ud");
        fs::create_dir_all(run.join("agent-scratch")).expect("a scratch folder");
        // The CLI names the folder after the real path: on macOS `/tmp` is `/private/tmp`.
        let real = fs::canonicalize(run.join("agent-scratch")).expect("the real path");
        let dir = logs_dir(&run);
        let _ = fs::remove_dir_all(scratch_root().join(format!("logs-{}", std::process::id())));
        assert_eq!(
            dir.file_name().unwrap().to_string_lossy(),
            real.display().to_string().replace('/', "-")
        );
    }
}
