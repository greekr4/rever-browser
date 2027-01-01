mod flags;
#[cfg(unix)]
mod install;
mod launch;
mod md;
mod result;
mod upgrade;
#[cfg(windows)]
mod windows_start;

use launch::Endpoint;
use rever_control::{
    client::ControlClient,
    socket::{Call, descends_from},
};
use rever_core::paths::user_data_dir;
use rever_tool_profile::external_access::APPROVAL_REQUIRED;
use serde_json::{Value, json};
use std::{env, fs, io};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const GUIDE: &str = include_str!("../../../skills/rever/cli.md");
const END: &str = "<!-- END revb skill -->";
const USAGE: &str = "revb: drive Rever Browser

  revb skill [--full]             print the guide, optionally with the live catalog
  revb list                       list tools (--list works too)
  revb describe <tool>            show a tool and its input schema
  revb call <tool> [JSON]         pass an object or --key value flags
  revb run [--last] <steps.json | ->
                                 execute a JSON array of calls; --last prints
                                 only the final result or the failed step
  revb eval <file.js | ->        evaluate JavaScript in the current page
  revb md <url>                  print a page as Markdown. Outside Rever it is read
                                 in a tab of its own, which closes afterwards
  revb endpoint                  show socket path, version and pid
  revb install [--dry-run]       link ~/.local/bin/revb to this app's revb and
                                 write the rever skill for Claude Code and Codex
  revb uninstall [--dry-run]     remove only what revb install wrote
  revb upgrade                   download the newest signed dmg and open it

Agents outside Rever may read and drive pages, read the cookies of any site and
the storage of the selected tab, and replay or send requests. A capture moved to
another origin carries none of its headers or body. Nothing limits the rate, so
send one request at a time. A site whose tab the user holds is refused, and so
are script, probes and bulk sends. A refused call exits with status 3.

If the app is not running, revb starts it in the background and waits for its
first tab (30 s). Only one of several parallel calls starts it.
  --no-launch, REVER_NO_LAUNCH=1  fail at once instead of starting the app
  REVER_APP=<path.app>            app to start (default: the bundle holding revb,
                                  else /Applications/Rever Browser.app)
  REVER_LAUNCH_TIMEOUT=<seconds>  how long to wait for the app
  REVER_USER_DATA_DIR=<dir>       app data folder; a started app uses it too
  REVER_NO_UPDATE_CHECK=1         skip the daily check for a new release

  revb --version                  print the version";

/// [`USAGE`] as this system has it.
fn usage(windows: bool) -> String {
    if !windows {
        return USAGE.to_owned();
    }
    // There it comes as a zip: no bundle, nothing to link and no dmg.
    let cut = |text: &str, from: &str, to: &str, instead: &str| {
        let parts = text.split_once(from).and_then(|(before, rest)| {
            let (_, after) = rest.split_once(to)?;
            Some(format!("{before}{instead}{after}"))
        });
        parts.unwrap_or_else(|| text.to_owned())
    };
    let text = cut(USAGE, "  revb install", "open it\n", "");
    let text = cut(&text, "  REVER_NO_UPDATE_CHECK", "release\n", "");
    let app = "REVER_APP=<rever.exe>           app to start (default: the one beside revb)";
    cut(&text, "REVER_APP=", "Browser.app)", app)
}

fn data_dir() -> std::path::PathBuf {
    user_data_dir(
        |key| env::var(key).ok(),
        env::consts::OS,
        &env::var("HOME").unwrap_or_default(),
    )
}

/// Whether this revb runs under the app, as its own agents' revb does. The
/// server decides access the same way; this only picks the guide's text.
fn inside_app() -> bool {
    launch::read_endpoint(&data_dir())
        .is_ok_and(|ep| descends_from(std::process::id(), ep.pid as u32))
}

/// `cli.md` for this caller: the `outside` or the `inside` part, never both.
fn guide(inside: bool) -> String {
    let (keep, drop) = if inside {
        ("inside", "outside")
    } else {
        ("outside", "inside")
    };
    let mut out = String::new();
    let mut dropping = false;
    for line in GUIDE.lines() {
        if line == format!("<!-- {drop} -->") {
            dropping = true;
        } else if line == format!("<!-- /{drop} -->") {
            dropping = false;
        } else if !dropping && !line.ends_with(&format!("{keep} -->")) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The app's endpoint, starting the app first unless the caller opted out.
fn endpoint(auto: bool) -> Result<Endpoint, String> {
    let dir = data_dir();
    if !auto {
        return launch::live(&dir);
    }
    // Windows writes a canonical path in a way that few programs read.
    let whole = |exe: std::path::PathBuf| match cfg!(windows) {
        true => Ok(exe),
        false => exe.canonicalize(),
    };
    let exe = env::current_exe().and_then(whole).ok();
    let app = launch::app_bundle(exe.as_deref(), env::var("REVER_APP").ok().as_deref());
    let wait = launch::timeout(env::var("REVER_LAUNCH_TIMEOUT").ok().as_deref());
    #[cfg(not(windows))]
    let open = launch::Open {
        new_instance: env::var_os("REVER_USER_DATA_DIR").is_some_and(|dir| !dir.is_empty()),
    };
    #[cfg(windows)]
    let open = windows_start::Open;
    launch::ensure(&dir, &app, &open, wait)
}

fn input(file: &str) -> Result<String, String> {
    if file == "-" {
        io::read_to_string(io::stdin())
    } else {
        fs::read_to_string(file)
    }
    .map_err(|e| format!("{file}: {e}"))
}

fn format_value(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        _ => serde_json::to_string_pretty(value).unwrap(),
    }
}

fn first_sentence(description: &str) -> String {
    let line = description.lines().next().unwrap_or_default();
    let short = line
        .split_once(". ")
        .map_or(line, |(s, _)| &line[..=s.len()]);
    if short.chars().count() > 160 {
        format!("{}…", short.chars().take(157).collect::<String>())
    } else {
        short.to_owned()
    }
}

/// What `revb run --last` says when the app takes answers as read that it did not print.
const UNREAD: &str =
    "The answers of the steps before it were not printed: call browser_snapshot before you go on.";

/// One tool of the catalog. The app answers for a tool that is unknown or closed to this
/// caller as it would for a call of it.
fn find(client: &mut ControlClient, name: &str) -> Result<Value, String> {
    let catalog = client.request("__catalog", json!({"tool":name}))?;
    // An app before 0.3.8 gives every tool, whatever the arguments.
    let mut tools = catalog["tools"].as_array().into_iter().flatten();
    tools
        .find(|tool| tool["name"] == name)
        .cloned()
        .ok_or_else(|| format!("no tool named {name}. Run revb list for every tool."))
}

/// What `revb call <tool>` says about arguments it cannot read. The shell is the usual
/// reason: without the single quotes it takes the double quotes out of the JSON.
fn not_an_object(tool: &str, why: &str) -> String {
    format!(
        "the arguments of revb call must be one JSON object ({why}). Put it in single quotes, \
         so the shell leaves its double quotes in: revb call browser_click '{{\"ref\":\"r12\"}}'. \
         Flags work too: revb call browser_click --ref r12. \
         revb describe {tool} shows what {tool} takes."
    )
}

fn execute(cmd: &str, args: &[String], ep: &Endpoint) -> Result<String, String> {
    if cmd == "endpoint" {
        return Ok(format_value(
            &json!({"socket":ep.socket,"version":ep.version,"pid":ep.pid}),
        ));
    }
    let mut client = ControlClient::connect(&ep.socket, &ep.token)?
        .with_agent(rever_control::agent::current_id());
    if ep.version.split('.').take(2).ne(VERSION.split('.').take(2)) {
        eprintln!(
            "{}",
            format!(
                "[revb] warning: app is {}, this CLI/guide is {VERSION}. Check revb list.",
                ep.version
            )
            .replace(&ep.token, "[redacted]")
        );
    }
    let arg = args.first().map(String::as_str);
    let value = match cmd {
        "list" | "--list" | "skill" => {
            let catalog = client.request("__catalog", Value::Null)?;
            let mut tools = catalog["tools"].as_array().cloned().unwrap_or_default();
            tools.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            let mut lines = Vec::new();
            if cmd == "skill" {
                lines.push(format!(
                    "## Live tool catalog ({} tools, app {})\n",
                    tools.len(),
                    ep.version
                ));
            }
            for tool in tools {
                let name = tool["name"].as_str().unwrap_or_default();
                let text = first_sentence(tool["description"].as_str().unwrap_or_default());
                lines.push(if cmd == "skill" {
                    format!("- `{name}` — {text}")
                } else {
                    format!("{name}\t{text}")
                });
            }
            if let Some(closed) = catalog["closed"].as_u64() {
                lines.push(format!(
                    "{closed} more tools are closed to agents outside Rever. Ask the user to do that step in Rever, or the agent inside it."
                ));
            }
            return Ok(lines.join("\n"));
        }
        "describe" => {
            let tool = find(&mut client, arg.ok_or("usage: revb describe <tool>")?)?;
            json!({"name":tool["name"],"description":tool["description"],"inputSchema":tool["inputSchema"]})
        }
        "call" => {
            let name = arg.ok_or("usage: revb call <tool> [JSON | --key value]")?;
            let input = match &args[1..] {
                [] => json!({}),
                flags if flags[0].starts_with("--") => {
                    flags::parse(&find(&mut client, name)?["inputSchema"], flags)?
                }
                [raw] => {
                    serde_json::from_str(raw).map_err(|e| not_an_object(name, &e.to_string()))?
                }
                more => {
                    let why = format!("the shell gave revb {} words", more.len());
                    return Err(not_an_object(name, &why));
                }
            };
            if !input.is_object() {
                return Err(not_an_object(name, "this is other JSON"));
            }
            return result::said(&mut client, name, input, &ep.token);
        }
        "run" => {
            let last = args.iter().any(|arg| arg == "--last");
            let file = args.iter().find(|arg| *arg != "--last");
            let steps: Vec<Call> = serde_json::from_str(&input(file.map_or("-", String::as_str))?)
                .map_err(|e| format!("invalid JSON step list: {e}"))?;
            if steps
                .iter()
                .any(|s| s.tool.trim().is_empty() || !s.args.is_object())
            {
                return Err("each step needs a tool name and optional object args".into());
            }
            let mut results = Vec::new();
            let count = steps.len();
            // The tab each step before was in, null for the selected one.
            let mut tabs: Vec<Value> = Vec::new();
            for (index, mut step) in steps.into_iter().enumerate() {
                // In a tab of its own an agent is told what changed since the answer before,
                // and nobody prints that one.
                if last && index > 0 && index + 1 == count && step.args.get("whole").is_none() {
                    let tool = find(&mut client, &step.tool).unwrap_or_default();
                    if tool["inputSchema"]["properties"]["whole"].is_object() {
                        step.args["whole"] = true.into();
                    }
                }
                let tab = step.args["tab"].clone();
                let whole = (step.tool == "browser_snapshot" || step.args["whole"] == true)
                    && tabs.iter().all(|before| *before == tab);
                match result::said(&mut client, &step.tool, step.args, &ep.token) {
                    Ok(said) if last && index + 1 == count => {
                        if !tabs.is_empty() && !whole {
                            eprintln!("[revb] {UNREAD}");
                        }
                        return Ok(said);
                    }
                    Ok(said) => {
                        if step.tool.starts_with("browser_") {
                            tabs.push(tab);
                        }
                        results.push(said);
                    }
                    Err(error) => {
                        let unread = if last && !tabs.is_empty() {
                            format!("\n{UNREAD}")
                        } else {
                            String::new()
                        };
                        if !last {
                            let partial = result::list(&results);
                            println!("{}", partial.replace(&ep.token, "[redacted]"));
                        }
                        return Err(format!(
                            "step {} ({}): {error}{unread}",
                            index + 1,
                            step.tool
                        ));
                    }
                }
            }
            return Ok(result::list(&results));
        }
        "eval" => {
            let code = input(arg.ok_or("usage: revb eval <file.js | ->")?)?;
            let args = json!({"expression":code});
            return result::said(&mut client, "browser_evaluate", args, &ep.token);
        }
        "md" => {
            let url = arg.ok_or("usage: revb md <url>")?;
            if !inside_app() {
                let read = md::read(&mut client, url, &ep.token, md::LIMIT)?;
                return Ok(format_value(&read));
            }
            result::said(
                &mut client,
                "browser_navigate",
                json!({"url":url}),
                &ep.token,
            )?;
            let text = result::said(
                &mut client,
                "browser_snapshot",
                json!({"markdown":true}),
                &ep.token,
            )?;
            return Ok(match text.split_once("--- page markdown ---") {
                Some((_, md)) => md.trim().to_owned(),
                None => text,
            });
        }
        _ => unreachable!(),
    };
    Ok(format_value(&value))
}

fn run_live(cmd: &str, args: &[String], auto: bool) -> Result<(), String> {
    let ep = endpoint(auto)?;
    let redact = |s: String| s.replace(&ep.token, "[redacted]");
    let output = execute(cmd, args, &ep).map_err(redact)?;
    println!("{}", redact(output));
    Ok(())
}

fn run() -> Result<(), String> {
    let mut args: Vec<_> = env::args().skip(1).collect();
    let flag = args.iter().any(|arg| arg == "--no-launch");
    args.retain(|arg| arg != "--no-launch");
    let auto = launch::launch_allowed(flag, env::var("REVER_NO_LAUNCH").ok().as_deref());
    let cmd = args.first().map_or("--help", String::as_str);
    match cmd {
        "--help" | "-h" => {
            println!("{}", usage(cfg!(windows)));
            return Ok(());
        }
        "skill" => {
            println!("# revb {VERSION}\n\n{}", guide(inside_app()));
            if args.iter().any(|arg| arg == "--full")
                && let Err(error) = run_live(cmd, &args[1..], false)
            {
                eprintln!("[revb] live tool list unavailable: {error}");
            }
            println!("{END}");
            return Ok(());
        }
        "install" | "uninstall" => return setup(cmd, &args[1..]),
        "upgrade" if args.len() == 1 => {
            println!("{}", upgrade::upgrade()?);
            return Ok(());
        }
        "list" | "--list" | "endpoint" | "run" => (),
        "call" | "describe" | "md" | "eval" if args.len() > 1 => (),
        _ => return Err(usage(cfg!(windows))),
    }
    run_live(cmd, &args[1..], auto)
}

#[cfg(windows)]
fn setup(cmd: &str, _: &[String]) -> Result<(), String> {
    Err(format!(
        "revb {cmd} does not work on Windows yet. Add the folder of revb.exe to your PATH."
    ))
}

/// `revb install` and `revb uninstall`. Neither touches the app.
#[cfg(unix)]
fn setup(cmd: &str, args: &[String]) -> Result<(), String> {
    let dry_run = match args {
        [] => false,
        [flag] if flag == "--dry-run" => true,
        _ => return Err(format!("usage: revb {cmd} [--dry-run]")),
    };
    let home = env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(std::path::PathBuf::from)
        .ok_or("HOME is not set")?;
    let (steps, kept) = if cmd == "install" {
        let exe = env::current_exe()
            .and_then(|exe| exe.canonicalize())
            .map_err(|e| format!("cannot find this revb: {e}"))?;
        (
            install::plan_install(&home, &exe, &install::stamp())?,
            Vec::new(),
        )
    } else {
        install::plan_uninstall(&home)
    };
    for step in &steps {
        if dry_run {
            println!("would {step}");
        } else {
            install::apply(step)?;
            println!("{step}");
        }
    }
    for line in kept {
        println!("{line}");
    }
    if steps.is_empty() && cmd == "uninstall" {
        println!("nothing to remove");
    }
    if cmd == "install"
        && let Some(hint) = install::path_hint(&home, env::var_os("PATH").as_deref())
    {
        println!("{hint}");
    }
    Ok(())
}

/// 3 for a call an external caller may not make, else 1.
fn exit_code(message: &str) -> i32 {
    if message.ends_with(&format!("(error code: {APPROVAL_REQUIRED})")) {
        3
    } else {
        1
    }
}

/// The daily release check runs beside the command; `revb upgrade` checks itself.
fn update_notice() -> Option<std::thread::JoinHandle<Option<String>>> {
    let cache = upgrade::cache_dir()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    (upgrade::check_enabled() && env::args().nth(1).as_deref() != Some("upgrade"))
        .then(|| std::thread::spawn(move || upgrade::notice(&cache, now)))
}

fn main() {
    // Before the look for a release, which keeps a file.
    let mut words = env::args().skip(1).filter(|word| word != "--no-launch");
    if words.next().as_deref() == Some("--version") {
        println!("revb {VERSION}");
        return;
    }
    let notice = update_notice();
    let result = run();
    if let Some(line) = notice.and_then(|check| check.join().ok().flatten()) {
        eprintln!("{line}");
    }
    if let Err(message) = result {
        eprintln!("revb: {message}");
        std::process::exit(exit_code(&message));
    }
}

#[cfg(test)]
mod tests {
    use rever_tool_profile::risky_tools::is_own_cli;

    use super::*;

    #[test]
    fn the_help_on_windows_names_nothing_of_macos() {
        assert_eq!(usage(false), USAGE);
        let text = usage(true);
        for gone in ["install", ".app", "dmg", "UPDATE", "link"] {
            assert!(!text.contains(gone), "{gone}: {text}");
        }
        assert!(text.contains("\n  REVER_APP=<rever.exe>  "), "{text}");
        assert!(text.contains("revb endpoint ") && text.contains("\n  revb --version "));
    }

    #[test]
    fn guide_keeps_one_audience() {
        let outside = guide(false);
        assert!(
            outside.contains("## Browse, do not sign in")
                && !outside.contains("## You run inside Rever")
        );
        let inside = guide(true);
        assert!(
            inside.contains("## You run inside Rever")
                && !inside.contains("## Browse, do not sign in")
        );
        // Rever refuses the cookie import to its own agents, so only outside ones learn it.
        assert!(outside.contains("import_browser_cookies"));
        assert!(!inside.contains("import_browser_cookies"));
        // So it does with a call that closes a tab.
        for closes in ["--action close", "--action finish"] {
            assert!(outside.contains(closes) && !inside.contains(closes));
        }
        for text in [&outside, &inside] {
            assert!(!text.contains("<!--"), "{text}");
            assert!(text.contains("## Work DOM first") && text.contains("## Commands"));
        }
    }

    #[test]
    fn every_command_in_a_code_block_of_the_inside_guide_runs_without_asking() {
        let inside = guide(true);
        let mut commands = 0;
        for block in inside.split("```").skip(1).step_by(2) {
            for line in block.lines().filter(|line| line.contains("revb ")) {
                let line = line.split("  #").next().unwrap().replace(['<', '>'], "");
                assert!(is_own_cli(&line), "{line}");
                commands += 1;
            }
        }
        assert!(commands > 9, "{commands}");
        // Outside agents do not pass this gate, so their guide keeps the step files.
        assert!(guide(false).contains("revb run steps.json"));
    }
}
