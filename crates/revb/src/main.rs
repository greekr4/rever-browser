mod flags;
mod result;

use rever_control::{client::ControlClient, socket::Call};
use rever_core::paths::user_data_dir;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{env, fs, io};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const GUIDE: &str = include_str!("../../../skills/rever/cli.md");
const END: &str = "<!-- END revb skill -->";
const USAGE: &str = "revb — drive a running Rever Browser

  revb skill [--full]             print the guide, optionally with the live catalog
  revb list                       list tools (--list works too)
  revb describe <tool>            show a tool and its input schema
  revb call <tool> [JSON]         pass an object or --key value flags
  revb run <steps.json | ->      execute a JSON array of calls
  revb eval <file.js | ->        evaluate JavaScript in the current page
  revb md <url>                  open a page and print Markdown
  revb endpoint                  show socket path, version and pid";

#[derive(Deserialize)]
struct Endpoint {
    socket: String,
    version: String,
    pid: i32,
    token: String,
}

fn endpoint() -> Result<Endpoint, String> {
    let dir = user_data_dir(
        |key| env::var(key).ok(),
        env::consts::OS,
        &env::var("HOME").unwrap_or_default(),
    );
    let file = dir.join("control-endpoint.json");
    let bytes = fs::read(&file).map_err(|e| {
        format!(
            "cannot read {} ({e}). Start the app, then retry.",
            file.display()
        )
    })?;
    let ep: Endpoint =
        serde_json::from_slice(&bytes).map_err(|_| "invalid control endpoint. Restart the app.")?;
    if ep.socket.is_empty() || ep.token.is_empty() || ep.pid <= 0 {
        return Err("invalid control endpoint. Restart the app.".into());
    }
    // Signal zero checks for a stale endpoint without sending a signal.
    if unsafe { libc::kill(ep.pid, 0) } == -1
        && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    {
        return Err("Rever Browser is not running. Start the app, then retry.".into());
    }
    Ok(ep)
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

fn find(client: &mut ControlClient, name: &str) -> Result<Value, String> {
    client
        .list_tools()?
        .into_iter()
        .find(|tool| tool["name"] == name)
        .ok_or_else(|| format!("no tool named {name}. Run revb list for every tool."))
}

fn execute(cmd: &str, args: &[String], ep: &Endpoint) -> Result<String, String> {
    if cmd == "endpoint" {
        return Ok(format_value(
            &json!({"socket":ep.socket,"version":ep.version,"pid":ep.pid}),
        ));
    }
    let mut client = ControlClient::connect(&ep.socket, &ep.token)?;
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
            let mut tools = client.list_tools()?;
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
                [raw] => serde_json::from_str(raw).map_err(|e| e.to_string())?,
                _ => return Err("revb call takes one JSON object or --key value flags".into()),
            };
            if !input.is_object() {
                return Err("revb call takes a JSON object".into());
            }
            result::call(&mut client, name, input, &ep.token)?
        }
        "run" => {
            let steps: Vec<Call> = serde_json::from_str(&input(arg.unwrap_or("-"))?)
                .map_err(|e| format!("invalid JSON step list: {e}"))?;
            if steps
                .iter()
                .any(|s| s.tool.trim().is_empty() || !s.args.is_object())
            {
                return Err("each step needs a tool name and optional object args".into());
            }
            let mut results = Vec::new();
            for (index, step) in steps.into_iter().enumerate() {
                match result::call(&mut client, &step.tool, step.args, &ep.token) {
                    Ok(value) => results.push(value),
                    Err(error) => {
                        let partial = format_value(&Value::Array(results));
                        println!("{}", partial.replace(&ep.token, "[redacted]"));
                        return Err(format!("step {} ({}): {error}", index + 1, step.tool));
                    }
                }
            }
            Value::Array(results)
        }
        "eval" => {
            let code = input(arg.ok_or("usage: revb eval <file.js | ->")?)?;
            result::call(
                &mut client,
                "browser_evaluate",
                json!({"expression":code}),
                &ep.token,
            )?
        }
        "md" => {
            let url = arg.ok_or("usage: revb md <url>")?;
            result::call(
                &mut client,
                "browser_navigate",
                json!({"url":url}),
                &ep.token,
            )?;
            let snap = result::call(
                &mut client,
                "browser_snapshot",
                json!({"markdown":true}),
                &ep.token,
            )?;
            let text = format_value(&snap);
            return Ok(match text.split_once("--- page markdown ---") {
                Some((_, md)) => md.trim().to_owned(),
                None => text,
            });
        }
        _ => unreachable!(),
    };
    Ok(format_value(&value))
}

fn run_live(cmd: &str, args: &[String]) -> Result<(), String> {
    let ep = endpoint()?;
    let redact = |s: String| s.replace(&ep.token, "[redacted]");
    let output = execute(cmd, args, &ep).map_err(redact)?;
    println!("{}", redact(output));
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args().skip(1).collect();
    let cmd = args.first().map_or("--help", String::as_str);
    match cmd {
        "--help" | "-h" => {
            println!("{USAGE}");
            return Ok(());
        }
        "skill" => {
            println!("# revb {VERSION}\n\n{GUIDE}");
            if args.iter().any(|arg| arg == "--full")
                && let Err(error) = run_live(cmd, &args[1..])
            {
                eprintln!("[revb] live tool list unavailable: {error}");
            }
            println!("{END}");
            return Ok(());
        }
        "list" | "--list" | "endpoint" | "run" => (),
        "call" | "describe" | "md" | "eval" if args.len() > 1 => (),
        _ => return Err(USAGE.into()),
    }
    run_live(cmd, &args[1..])
}

fn main() {
    if let Err(message) = run() {
        eprintln!("revb: {message}");
        std::process::exit(1);
    }
}
