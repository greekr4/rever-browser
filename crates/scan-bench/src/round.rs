//! Several API scans of several copies, one after the other, and one table of them.
//!
//! One run says little: the same scan finds more one time and less the next. A round
//! shows the lowest, the median and the highest of the runs that count.

use std::path::Path;

use serde_json::Value;

use crate::{apiscan, grouped};

const USAGE: &str = "usage: scan-bench round --runs N <site or run folder>... [flags of api]";

/// The flags of `api` that take no value.
const SWITCHES: [&str; 2] = ["--no-explore", "--sign-in"];

/// What the arguments of a round ask for.
#[derive(Debug, PartialEq)]
struct Asked {
    runs: usize,
    sites: Vec<String>,
    /// Handed to every run as they are.
    flags: Vec<String>,
}

fn asked(args: &[String]) -> Result<Asked, String> {
    let mut asked = Asked {
        runs: 0,
        sites: Vec::new(),
        flags: Vec::new(),
    };
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if !arg.starts_with("--") {
            asked.sites.push(arg.clone());
            continue;
        }
        if SWITCHES.contains(&arg.as_str()) {
            asked.flags.push(arg.clone());
            continue;
        }
        let value = rest
            .next()
            .ok_or_else(|| format!("{USAGE}: {arg} needs a value"))?;
        if arg == "--runs" {
            asked.runs = value
                .parse()
                .map_err(|_| format!("{USAGE}: --runs is a number"))?;
        } else {
            asked.flags.extend([arg.clone(), value.clone()]);
        }
    }
    if asked.runs == 0 || asked.sites.is_empty() {
        return Err(USAGE.to_owned());
    }
    Ok(asked)
}

/// The runs of one copy.
#[derive(Default)]
struct Site {
    name: String,
    /// The `score.json` of every run that was scored.
    scores: Vec<Value>,
    /// Why the others have none.
    failed: Vec<String>,
    /// The runs of the round that need not be made any more.
    made: usize,
}

/// `round --runs N <site>... [flags]`. Every site is scanned once before any is scanned
/// again, never two at once. A run that fails does not end the round, a limit of the
/// subscription does. A finished run folder in place of a site is a run of a round that
/// was stopped: it goes into the table, and if it counts its site needs one run less.
pub fn run(args: &[String], root: &Path) -> Result<(), String> {
    let asked = asked(args)?;
    let mut sites: Vec<Site> = Vec::new();
    let mut options = Vec::new();
    let mut folders = std::collections::BTreeSet::new();
    for name in &asked.sites {
        let score = Path::new(name).join("score.json");
        if let Ok(text) = std::fs::read_to_string(&score) {
            let score: Value = serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", score.display()))?;
            if !folders.insert(score["run"].to_string()) {
                return Err(format!("{name} is named twice"));
            }
            let name = score["site"].as_str().unwrap_or_default().to_owned();
            let site = site(&mut sites, &name);
            site.made += usize::from(score["counts"] == true);
            site.scores.push(score);
            continue;
        }
        let args: Vec<String> = [name.clone()]
            .into_iter()
            .chain(asked.flags.iter().cloned())
            .collect();
        // Every site is read before the first run, so a wrong name costs nothing.
        let mut run = apiscan::api_options(&args, root)?;
        // Picked once: a build that lands during the round is not of it.
        if run.app.as_os_str().is_empty() {
            run.app = apiscan::newest_app().ok_or("no app under ~/.rever-e2e/builds")?;
        }
        let name = apiscan::site_name(&run.truth);
        site(&mut sites, &name);
        options.push((name, run));
    }
    let mut stopped = None;
    'round: for number in 1..=asked.runs {
        for (name, options) in &options {
            let site = site(&mut sites, name);
            if site.made >= number {
                continue;
            }
            site.made += 1;
            println!("\n== round: run {number} of {} of {name} ==", asked.runs);
            let limit = match apiscan::run_scored(options, root) {
                Ok(score) => {
                    let limit = score["limit"].is_object().then(|| score["limit"].clone());
                    site.scores.push(score);
                    limit
                }
                Err(failed) => {
                    eprintln!("no score: {}", failed.why);
                    site.failed.push(failed.why);
                    failed.limit.map(|limit| serde_json::json!(limit))
                }
            };
            if limit.is_some() {
                stopped = limit;
                break 'round;
            }
            if crate::told_to_stop() {
                break 'round;
            }
        }
    }
    print!("\n{}", table(&sites));
    match stopped {
        None if crate::told_to_stop() => Err("the round was told to stop".to_owned()),
        None => Ok(()),
        Some(limit) => Err(format!(
            "the round stopped at the {} limit of the subscription. It opens again at {}. \
             Name the finished run folders beside the sites to go on",
            limit["window"].as_str().unwrap_or("unknown"),
            limit["resets_at"]
                .as_str()
                .unwrap_or("a time the CLI did not name")
        )),
    }
}

fn site<'a>(sites: &'a mut Vec<Site>, name: &str) -> &'a mut Site {
    let at = sites.iter().position(|site| site.name == name);
    let at = at.unwrap_or_else(|| {
        sites.push(Site {
            name: name.to_owned(),
            ..Site::default()
        });
        sites.len() - 1
    });
    &mut sites[at]
}

/// The lowest, the median and the highest. The median of an even number of runs is the
/// lower one of the two in the middle, so that every figure is one of a real run.
fn spread(mut values: Vec<u64>) -> [u64; 3] {
    values.sort_unstable();
    match values.as_slice() {
        [] => [0; 3],
        all => [all[0], all[(all.len() - 1) / 2], all[all.len() - 1]],
    }
}

/// `9 11 12 of 20`.
fn of(spread: [u64; 3], expected: u64) -> String {
    let [low, median, high] = spread;
    format!("{low} {median} {high} of {expected}")
}

/// The table of a round. Only runs that count are in its figures.
fn table(sites: &[Site]) -> String {
    const HOWS: [&str; 3] = ["load", "action", "source"];
    let number = |score: &Value, path: &str| score.pointer(path).and_then(Value::as_u64);
    let mut rows = vec![
        [
            "site",
            "runs",
            "found",
            "of reachable",
            "on load",
            "by action",
            "in source",
            "GraphQL operations",
            "of reachable",
            "tokens",
            "seconds",
            "app MB",
            "CLI MB",
        ]
        .map(str::to_owned),
    ];
    let mut notes = String::new();
    let mut left_out = Vec::new();
    // The spreads and the expected of all sites, in the order of the columns.
    let mut totals = [([0; 3], 0); 7];
    let (mut tokens, mut secs, mut app, mut cli) = (0, 0, 0, 0);
    for site in sites {
        let counted: Vec<&Value> = site
            .scores
            .iter()
            .filter(|score| score["counts"] == true)
            .collect();
        let runs = format!(
            "{} of {}",
            counted.len(),
            site.scores.len() + site.failed.len()
        );
        let all = |path: &str| -> Vec<u64> {
            counted
                .iter()
                .filter_map(|score| number(score, path))
                .collect()
        };
        let figure = |found: &str, expected: &str| {
            (
                spread(all(found)),
                all(expected).into_iter().max().unwrap_or(0),
            )
        };
        let figures = [
            figure("/found", "/expected"),
            figure("/reachable/found", "/reachable/expected"),
            figure("/by_how/load/found", "/by_how/load/expected"),
            figure("/by_how/action/found", "/by_how/action/expected"),
            figure("/by_how/source/found", "/by_how/source/expected"),
            figure("/operations/called", "/operations/expected"),
            figure(
                "/operations/reachable/found",
                "/operations/reachable/expected",
            ),
        ];
        for (total, figure) in totals.iter_mut().zip(figures) {
            total
                .0
                .iter_mut()
                .zip(figure.0)
                .for_each(|(sum, one)| *sum += one);
            total.1 += figure.1;
        }
        let cell = |(spread, expected): ([u64; 3], u64)| match expected {
            0 => "-".to_owned(),
            expected => of(spread, expected),
        };
        let median = |path: &str| spread(all(path))[1];
        let highest = |path: &str| spread(all(path))[2];
        if counted.is_empty() {
            left_out.push(site.name.as_str());
        }
        let (used, took) = (median("/tokens"), median("/duration_secs"));
        let memory = (highest("/peak_footprint_mb"), highest("/peak_cli_mb"));
        tokens += used;
        secs += took;
        app = app.max(memory.0);
        cli = cli.max(memory.1);
        let [found, reachable, load, action, source, operations, called] = figures.map(cell);
        rows.push([
            site.name.clone(),
            runs,
            found,
            reachable,
            load,
            action,
            source,
            operations,
            called,
            grouped(used),
            grouped(took),
            grouped(memory.0),
            grouped(memory.1),
        ]);
        notes.push_str(&notes_of(site, &counted, &HOWS));
    }
    let cell = |(spread, expected): ([u64; 3], u64)| match expected {
        0 => "-".to_owned(),
        expected => of(spread, expected),
    };
    let [found, reachable, load, action, source, operations, called] = totals.map(cell);
    rows.push([
        "sum".to_owned(),
        String::new(),
        found,
        reachable,
        load,
        action,
        source,
        operations,
        called,
        grouped(tokens),
        grouped(secs),
        grouped(app),
        grouped(cli),
    ]);
    if !left_out.is_empty() {
        notes.insert_str(
            0,
            &format!("Not in the sum, no run counts: {}\n", left_out.join(", ")),
        );
    }
    let scores: Vec<&Value> = sites.iter().flat_map(|site| &site.scores).collect();
    let of_all = |field: &str| distinct(scores.iter().copied(), field);
    let of_all = if scores.is_empty() {
        String::new()
    } else {
        format!(
            "build {}   model {}   effort {}\n",
            of_all("build"),
            of_all("session_model"),
            of_all("effort")
        )
    };
    format!(
        "{}Found is lowest, median and highest of the runs that count, and the sum adds up the \
         rows: no single pass over the sites has to have come to it. Reachable is what a scan of \
         the pages can find: no source entry, no danger call and not the call that signed the \
         run in. GraphQL operations are \
         those the pages called: the scan lists their URL and does not name them. Tokens and \
         seconds are medians, memory is the highest.\n{of_all}{notes}",
        aligned(&rows),
    )
}

/// The values that the scores have in `field`. More than one says that the runs do not
/// compare.
fn distinct<'a>(scores: impl Iterator<Item = &'a Value>, field: &str) -> String {
    let values: std::collections::BTreeSet<String> = scores
        .map(|score| &score[field])
        .map(|value| {
            value
                .as_str()
                .map_or_else(|| value.to_string(), str::to_owned)
        })
        .collect();
    values.into_iter().collect::<Vec<_>>().join(" and ")
}

/// What the figures of a site do not show: what the runs missed and how often, what was
/// wrong and which runs do not count.
fn notes_of(site: &Site, counted: &[&Value], hows: &[&str]) -> String {
    let mut notes = format!("\n{}\n", site.name);
    for (field, what) in [("session", "sign in"), ("expected", "size of the key")] {
        let values = distinct(counted.iter().copied(), field);
        if values.contains(" and ") {
            notes.push_str(&format!("  the runs differ in the {what}: {values}\n"));
        }
    }
    let names = |score: &Value, field: &str| -> Vec<String> {
        score[field]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|name| name.as_str().map(str::to_owned))
            .collect()
    };
    if let Some(first) = counted.first() {
        for how in hows {
            // How many runs missed it: the endpoints of the key, in its order.
            let mut missed = std::collections::BTreeMap::<usize, Vec<String>>::new();
            for endpoint in first["endpoints"].as_array().into_iter().flatten() {
                let id = endpoint["id"].as_str().unwrap_or_default();
                let runs = counted
                    .iter()
                    .filter(|score| names(score, "missed").iter().any(|name| name == id))
                    .count();
                if endpoint["how"] != *how || runs == 0 {
                    continue;
                }
                let mark = match (&endpoint["danger"], &endpoint["reachable"]) {
                    (Value::Bool(true), _) => " (danger)",
                    (_, Value::Bool(false)) if *how == "action" => " (the sign in)",
                    _ => "",
                };
                missed.entry(runs).or_default().push(format!("{id}{mark}"));
            }
            for (runs, names) in missed.iter().rev() {
                notes.push_str(&format!(
                    "  missed in {runs} of {} runs, {how}: {}\n",
                    counted.len(),
                    names.join(", ")
                ));
            }
        }
        let mut wrong = std::collections::BTreeMap::<String, usize>::new();
        for name in counted.iter().flat_map(|score| names(score, "wrong")) {
            *wrong.entry(name).or_default() += 1;
        }
        for (name, runs) in wrong {
            notes.push_str(&format!(
                "  wrong in {runs} of {} runs: {name}\n",
                counted.len()
            ));
        }
    }
    for score in counted {
        let missed = names(score, "missed");
        notes.push_str(&format!(
            "  {} found {} and missed {}\n",
            score["run"].as_str().unwrap_or("a run"),
            score["found"],
            if missed.is_empty() {
                "none".to_owned()
            } else {
                missed.join(", ")
            }
        ));
    }
    for score in site.scores.iter().filter(|score| score["counts"] != true) {
        notes.push_str(&format!(
            "  {} does not count: {}\n",
            score["run"].as_str().unwrap_or("a run"),
            names(score, "not_counted").join("; ")
        ));
    }
    for why in &site.failed {
        notes.push_str(&format!("  a run without a score: {why}\n"));
    }
    notes
}

/// The rows as lines of one width a column.
fn aligned<const N: usize>(rows: &[[String; N]]) -> String {
    let width = |column: usize| rows.iter().map(|row| row[column].len()).max().unwrap_or(0);
    let mut text = String::new();
    for row in rows {
        let line: Vec<String> = row
            .iter()
            .enumerate()
            .map(|(column, cell)| format!("{cell:<0$}", width(column)))
            .collect();
        text.push_str(line.join("   ").trim_end());
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(list: &str) -> Vec<String> {
        list.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn a_round_takes_its_sites_and_hands_the_flags_of_api_on() {
        let asked = asked(&args(
            "--model claude-opus-5-6 --runs 3 exchange --sign-in tracker --pages 16",
        ))
        .expect("asked");
        assert_eq!(asked.runs, 3);
        assert_eq!(asked.sites, ["exchange", "tracker"]);
        assert_eq!(
            asked.flags,
            args("--model claude-opus-5-6 --sign-in --pages 16")
        );
        for bad in [
            "--runs 3",
            "exchange",
            "exchange --runs",
            "exchange --runs x",
        ] {
            assert!(super::asked(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_median_is_the_figure_of_a_run() {
        assert_eq!(spread(vec![12, 9, 11]), [9, 11, 12]);
        assert_eq!(spread(vec![12, 9, 11, 10]), [9, 10, 12]);
        assert_eq!(spread(Vec::new()), [0; 3]);
    }

    fn score(found: u64, missed: &[&str], wrong: &[&str]) -> Value {
        json!({
            "run": format!("run-{found}"), "counts": true, "not_counted": [],
            "build": "b1", "session_model": "claude-opus-5-6", "effort": "medium", "session": "user",
            "expected": 4, "found": found, "missed": missed, "wrong": wrong,
            "reachable": {"found": found, "expected": 2},
            "by_how": {"load": {"found": found, "expected": 3}, "source": {"found": 0, "expected": 1}},
            "tokens": found * 1_000, "duration_secs": 60 * found,
            "peak_footprint_mb": 500 + found, "peak_cli_mb": 900,
            "endpoints": [
                {"id": "a", "how": "load"}, {"id": "b", "how": "load"},
                {"id": "pay", "how": "load", "danger": true}, {"id": "s", "how": "source"}
            ]
        })
    }

    #[test]
    fn the_table_shows_the_spread_of_the_runs_that_count_and_names_the_rest() {
        let changed = |mut score: Value, field: &str, value: &str| {
            score[field] = json!(value);
            score
        };
        let mut other = changed(score(3, &["s"], &[]), "build", "b2");
        other["counts"] = json!(false);
        other["not_counted"] = json!(["the sessions ran on claude-haiku-5-5"]);
        let sites = [
            Site {
                name: "one".to_owned(),
                scores: vec![
                    score(1, &["b", "pay", "s"], &["GET /x"]),
                    changed(score(2, &["pay", "s"], &["GET /x"]), "session", "anon"),
                    other,
                ],
                failed: vec!["the scan did not end in 1200 s".to_owned()],
                made: 4,
            },
            Site {
                name: "two".to_owned(),
                scores: vec![{
                    let mut score = score(2, &["pay", "s"], &[]);
                    score["operations"] = json!({"expected": 20, "called": 14, "not_called": [],
                        "reachable": {"found": 14, "expected": 16}});
                    score
                }],
                failed: Vec::new(),
                made: 1,
            },
            Site {
                name: "three".to_owned(),
                failed: vec!["the app exited".to_owned()],
                ..Site::default()
            },
        ];
        let text = table(&sites);
        let row = |name: &str| -> Vec<String> {
            let line = text.lines().find(|line| line.starts_with(name));
            line.expect("a row")
                .split("   ")
                .map(|cell| cell.trim().to_owned())
                .filter(|cell| !cell.is_empty())
                .collect()
        };
        assert_eq!(
            row("one"),
            [
                "one",
                "2 of 4",
                "1 1 2 of 4",
                "1 1 2 of 2",
                "1 1 2 of 3",
                "-",
                "0 0 0 of 1",
                "-",
                "-",
                "1,000",
                "60",
                "502",
                "900"
            ]
        );
        assert_eq!(row("two")[7], "14 14 14 of 20");
        assert_eq!(
            row("sum"),
            [
                "sum",
                "3 3 4 of 8",
                "3 3 4 of 4",
                "3 3 4 of 6",
                "-",
                "0 0 0 of 2",
                "14 14 14 of 20",
                "14 14 14 of 16",
                "3,000",
                "180",
                "502",
                "900"
            ]
        );
        for line in [
            "  missed in 2 of 2 runs, load: pay (danger)",
            "  missed in 1 of 2 runs, load: b",
            "  missed in 2 of 2 runs, source: s",
            "  run-1 found 1 and missed b, pay, s",
            "  wrong in 2 of 2 runs: GET /x",
            "  run-3 does not count: the sessions ran on claude-haiku-5-5",
            "  a run without a score: the scan did not end in 1200 s",
            "Not in the sum, no run counts: three",
            "build b1 and b2   model claude-opus-5-6   effort medium",
            "  the runs differ in the sign in: anon and user",
        ] {
            assert!(text.lines().any(|found| found == line), "{line}\n{text}");
        }
    }
}
