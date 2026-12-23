//! scan-sites: local copies of well-known kinds of sites for API Scan.
//!
//!   cargo run -p scan-sites -- list
//!   cargo run -p scan-sites -- <site> [--hits FILE]
//!   cargo run -p scan-sites -- truth <site>
//!   cargo run -p scan-sites -- digest <site>
//!   cargo run -p scan-sites -- check
//!   cargo run -p scan-sites -- walk <site> LOG KEY
//!
//! A copy binds 127.0.0.1 on a fixed port. It writes a hit log with one JSON line per
//! request. `POST /__reset` brings its data back and empties the log.

mod academy;
mod admin;
mod assistant;
mod auth;
mod board;
mod booking;
mod delivery;
mod exchange;
mod feed;
mod graphql;
mod http;
mod mail;
mod map;
mod portal;
mod search;
mod shop;
mod site;
mod socket;
mod tracker;
mod truth;
mod video;
mod walk;

use std::path::PathBuf;

use site::{Site, serve};

/// What the command line can do with one copy.
struct Copy {
    name: &'static str,
    port: u16,
    key: &'static str,
    check: fn(&str) -> Result<(), Vec<String>>,
    digest: fn() -> String,
    walk: fn(&truth::Key, &str) -> Vec<String>,
    start: fn(Option<PathBuf>) -> Result<(), String>,
}

fn copy<S: Site>(start: fn(Option<PathBuf>) -> Result<(), String>) -> Copy {
    Copy {
        name: S::NAME,
        port: S::PORT,
        key: S::KEY,
        check: truth::check::<S>,
        digest: walk::digest::<S>,
        walk: walk::check::<S>,
        start,
    }
}

fn copies() -> Vec<Copy> {
    vec![
        copy::<shop::Shop>(serve::<shop::Shop>),
        copy::<feed::Feed>(serve::<feed::Feed>),
        copy::<admin::Admin>(serve::<admin::Admin>),
        copy::<video::Video>(serve::<video::Video>),
        copy::<search::Search>(serve::<search::Search>),
        copy::<mail::Mail>(serve::<mail::Mail>),
        copy::<booking::Booking>(serve::<booking::Booking>),
        copy::<map::Map>(serve::<map::Map>),
        copy::<board::Board>(serve::<board::Board>),
        copy::<exchange::Exchange>(serve::<exchange::Exchange>),
        copy::<tracker::Tracker>(serve::<tracker::Tracker>),
        copy::<delivery::Delivery>(serve::<delivery::Delivery>),
        copy::<academy::Academy>(serve::<academy::Academy>),
        copy::<assistant::Assistant>(serve::<assistant::Assistant>),
        copy::<portal::Portal>(serve::<portal::Portal>),
    ]
}

const USAGE: &str = "usage: scan-sites list | check | truth <site> | digest <site> | walk <site> LOG KEY | <site> [--hits FILE]";

fn run(args: &[String]) -> Result<String, String> {
    let Some((command, rest)) = args.split_first() else {
        return Err(USAGE.to_owned());
    };
    match command.as_str() {
        "list" => Ok(copies()
            .iter()
            .map(|copy| {
                format!(
                    "{}  http://127.0.0.1:{}/  scan-sites {}",
                    copy.name, copy.port, copy.name
                )
            })
            .collect::<Vec<_>>()
            .join("\n")),
        "check" => {
            let mut report = String::new();
            let mut agreed = true;
            for copy in copies() {
                match (copy.check)(copy.key) {
                    Ok(()) => {
                        report.push_str(&format!("{}: the key agrees with the copy\n", copy.name))
                    }
                    Err(problems) => {
                        agreed = false;
                        for problem in problems {
                            report.push_str(&format!("{}: {problem}\n", copy.name));
                        }
                    }
                }
            }
            if agreed { Ok(report) } else { Err(report) }
        }
        "truth" => {
            let name = rest.first().ok_or(USAGE.to_owned())?;
            Ok(find(name)?.key.to_string())
        }
        "digest" => {
            let name = rest.first().ok_or(USAGE.to_owned())?;
            Ok((find(name)?.digest)())
        }
        // A log and a key from outside: a new walk before the binary holds it.
        "walk" => {
            let [name, log, key] = rest else {
                return Err(USAGE.to_owned());
            };
            let read = |path: &String| {
                std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))
            };
            let key = serde_json::from_str(&read(key)?).map_err(|error| error.to_string())?;
            let problems = (find(name)?.walk)(&key, &read(log)?);
            match problems.is_empty() {
                true => Ok(format!("{name}: the walk agrees with the key\n")),
                false => Err(problems.join("\n")),
            }
        }
        name => {
            let copy = find(name)?;
            let hits = match rest {
                [] => std::env::temp_dir().join(format!("scan-sites-{name}-hits.jsonl")),
                [flag, file] if flag == "--hits" => PathBuf::from(file.as_str()),
                _ => return Err(USAGE.to_owned()),
            };
            eprintln!(
                "{} on http://127.0.0.1:{}  hit log: {}  answer key: scan-sites truth {name}  reset: POST /__reset",
                copy.name,
                copy.port,
                hits.display()
            );
            (copy.start)(Some(hits)).map(|()| String::new())
        }
    }
}

fn find(name: &str) -> Result<Copy, String> {
    copies()
        .into_iter()
        .find(|copy| copy.name == name)
        .ok_or_else(|| {
            format!(
                "{USAGE}. Known copies: {}",
                copies()
                    .iter()
                    .map(|copy| copy.name)
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        })
}

fn main() {
    match run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(text) => print!("{text}"),
        Err(problem) => {
            eprintln!("scan-sites: {problem}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_with(args: &[&str]) -> Result<String, String> {
        run(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn list_names_every_copy_with_its_port_and_its_command() {
        let list = run_with(&["list"]).expect("the list");
        assert!(
            list.contains("shop  http://127.0.0.1:8200/  scan-sites shop"),
            "{list}"
        );
    }

    #[test]
    fn truth_prints_the_key_of_a_copy() {
        assert_eq!(
            run_with(&["truth", "shop"]).expect("the key"),
            shop::Shop::KEY
        );
    }

    #[test]
    fn an_unknown_copy_or_an_unknown_flag_is_an_error() {
        assert!(run_with(&["nope"]).is_err());
        assert!(run_with(&["shop", "--port", "1"]).is_err());
    }
}
