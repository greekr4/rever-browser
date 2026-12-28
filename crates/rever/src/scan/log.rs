use std::sync::LazyLock;

use percent_encoding::percent_decode_str;
use regex::Regex;
use rever_core::traffic::StoredRequest;
use rever_tool_profile::risky_tools::{called_tool, is_own_cli};
use rever_tools_redteam::findings::MachineFinding;
use serde_json::Value;
use url::form_urlencoded;

use super::checks::severity_of_check;
use super::endpoints::{folded_path, path_of};
use super::novelty::names_a_value;
use crate::scan_report::{page_path, report_mask, scrub};

/// The title of a finding a `revb call finding_add` was given, when it has one.
pub(super) fn finding_title(args: Option<&Value>) -> Option<String> {
    ["title", "name"]
        .iter()
        .find_map(|key| args?.get(*key)?.as_str())
        .map(str::to_owned)
}

/// A `revb` tool call, said as a line of terminal activity: what the scan is
/// doing, not the raw tool name (the log read as "Bash / browser_navigate"
/// before). English, no em dash.
pub(super) fn tool_action(tool: &str, args: Option<&Value>) -> String {
    let field = |key: &str| args.and_then(|a| a.get(key)).and_then(Value::as_str);
    let target = field("url")
        .or_else(|| field("path"))
        .map(str::to_owned)
        .or_else(|| field("param").map(|p| format!("param {p}")))
        .or_else(|| field("requestId").map(|id| format!("req {id}")));
    let with = |verb: &str| match &target {
        Some(t) => format!("{verb} {t}"),
        None => verb.to_owned(),
    };
    match tool {
        "browser_navigate" => with("navigating"),
        "browser_click" => with("clicking"),
        "browser_type" | "browser_fill" => with("typing into"),
        "browser_tabs" => "listing tabs".to_owned(),
        "list_requests" => "listing captured requests".to_owned(),
        "replay_request" => with("replaying"),
        "raw_http" | "grpc_call" => with("sending a crafted request to"),
        "security_inspect" => "inspecting the response".to_owned(),
        "scan_secrets" => "scanning the response for secrets".to_owned(),
        "finding_add" => "recording a finding".to_owned(),
        "finding_list" => "reviewing the findings so far".to_owned(),
        t if t.ends_with("_probe") || t.ends_with("_test") => {
            let name = t.trim_end_matches("_probe").trim_end_matches("_test");
            match &target {
                Some(tg) => format!("probing {name} ({tg})"),
                None => format!("probing {name}"),
            }
        }
        other => with(&other.replace('_', " ")),
    }
}

/// A `revb call` and its tool in a text that is not split into words.
static CALL_IN_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"revb\W+(?:--no-launch\W+)*call\s+(?:--no-launch\s+)*['"\\]*(\w*)"#)
        .expect("built-in pattern compiles")
});

/// A bare shell command the worker ran itself, trimmed to one short line so the
/// log shows `$ <command>` instead of a blank "Bash". A `revb call` that could not be
/// read is written as the call and its tool alone: the rest may hold a password the
/// worker types. So is a call inside other text, such as the script of a `bash -c`.
pub(super) fn shell_summary(command: &str) -> String {
    let tool = called_tool(command).or_else(|| {
        // The words of such a line are certain, so a call it only searches for is none.
        if is_own_cli(command) {
            return None;
        }
        Some(CALL_IN_TEXT.captures(command)?[1].to_owned())
    });
    let one = match &tool {
        Some(tool) => {
            let name = tool.split(|c: char| !c.is_alphanumeric() && c != '_');
            let call = format!("revb call {}", name.take(1).collect::<String>());
            call.trim_end().to_owned()
        }
        None => command.to_owned(),
    };
    one_line(&one)
}

/// `text` as one short line.
fn one_line(text: &str) -> String {
    let words = text.split(|c: char| c.is_whitespace() || c.is_control());
    let words: Vec<&str> = words.filter(|word| !word.is_empty()).collect();
    let one = words.join(" ");
    if one.chars().count() > 60 {
        format!("{}...", one.chars().take(57).collect::<String>())
    } else {
        one
    }
}

/// A `check` of `endpoint` as the report names it, and `row` is the captured request it was
/// asked with. A query can carry a token, so it stays out. So does what was sent without a
/// name, as the whole query of `/verify?eyJ...` or a body that is only a token.
pub(super) fn check_name(
    check: &str,
    endpoint: &str,
    param: Option<&str>,
    row: Option<&StoredRequest>,
) -> String {
    let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
    let at = page_path(url);
    let Some(param) = param else {
        return format!("{check} {method} {at}");
    };
    let is_value = |sent: &str| {
        sent.split('&').any(|part| {
            let bare = part.trim_end_matches('=');
            let mut names = form_urlencoded::parse(bare.as_bytes()).map(|(name, _)| name);
            let name = names.next().unwrap_or_default();
            // An empty field ends with one `=`, and so does many a token.
            let is_field = part.strip_suffix('=') == Some(bare) && !names_a_value(&name);
            !bare.contains('=') && !is_field && (bare == param || name == param)
        })
    };
    let query = url.split_once('?').map(|(_, query)| query);
    let query = query.map(|query| query.split('#').next().unwrap_or(query));
    let body = row.and_then(StoredRequest::request_text);
    let shown = match query.is_some_and(is_value) || body.as_deref().is_some_and(is_value) {
        true => report_mask(param),
        // A form writes `kim@example.com` as `kim%40example.com`.
        false => scrub(&percent_decode_str(param).decode_utf8_lossy()),
    };
    format!("{check} {method} {at} {}", one_line(&shown))
}

/// Reasons [`failed_checks`] writes out for one check. A site that went down fails each
/// check once per endpoint, with another address in every reason.
const REASONS: usize = 3;

/// Why checks failed, as one line: every check that did, how often, and its reasons.
pub(super) fn failed_checks(failed: &[(&str, String)]) -> String {
    let mut checks: Vec<(&str, usize, Vec<&str>)> = Vec::new();
    for (check, reason) in failed {
        let at = checks.iter().position(|(known, ..)| known == check);
        let at = at.unwrap_or_else(|| {
            checks.push((check, 0, Vec::new()));
            checks.len() - 1
        });
        let (_, times, reasons) = &mut checks[at];
        *times += 1;
        if !reasons.contains(&reason.as_str()) {
            reasons.push(reason);
        }
    }
    let lines = checks.iter().map(|(check, times, reasons)| {
        let times = match times {
            1 => String::new(),
            _ => format!(" ({times} times)"),
        };
        let more = match reasons.len().saturating_sub(REASONS) {
            0 => String::new(),
            more => format!("; {more} more"),
        };
        let shown = reasons[..reasons.len().min(REASONS)].join("; ");
        format!("{check}{times}: {shown}{more}")
    });
    lines.collect::<Vec<_>>().join(" | ")
}

/// Whether a `finding_add` result shows the store actually saved a new finding.
/// A real save returns a JSON object carrying the new finding's `"id"`; the
/// dedup and noise gates return a plain `not saved: …` string, and a validation
/// error carries neither. A worker cut off at its deadline produces no result at
/// all, so its finding is simply never tallied. The tally thus matches the set
/// the report reads back from `findings.json`.
pub(super) fn finding_saved(result: &str) -> bool {
    result.contains("\"id\"") && !result.contains("not saved")
}

/// Machine checks whose finding is about the site and not about one endpoint: the token
/// every call carries, and the proxy in front of every address. They are stored once
/// per site.
const SITE_CHECKS: [&str; 2] = ["jwt", "http_smuggling"];

/// A finding for a machine check built straight from the probe result so the
/// scan records it without a model session. It is a hit (`vulnerable=true`) or a
/// candidate the probe reported without one.
/// `confirmed` means the probe actively proved impact (see `probe_confirmed`):
/// the finding is persisted Confirmed, with no model session needed.
/// `param` is the parameter the probe wrote into, when it takes one.
pub(super) fn machine_finding(
    check: &'static str,
    method: &str,
    url: &str,
    param: Option<&str>,
    evidence: &str,
    fired: bool,
    confirmed: bool,
) -> MachineFinding {
    let path = path_of(url);
    // One finding names all the addresses that a rule of the site does not guard.
    let most = if check == "access_control" {
        4_000
    } else {
        400
    };
    let summary: String = evidence.chars().take(most).collect();
    // A form writes `user[name]` as `user%5Bname%5D`.
    let param = param.map(|name| percent_decode_str(name).decode_utf8_lossy().into_owned());
    let place = match param.as_deref().map(one_line) {
        Some(name) if !name.is_empty() => format!(" in {name}"),
        _ => String::new(),
    };
    // A candidate keeps the rank its own finding rows gave it: an unconfirmed
    // report must not borrow the check's full severity.
    let worst = severity_of_check(check);
    let severity = match (fired, row_severity(evidence)) {
        // What is proven can be less than the worst the check looks for.
        (true, _) if confirmed => match super::probes::proven_severity(evidence) {
            Some(proven) if super::probes::rank(proven) < super::probes::rank(worst) => proven,
            _ => worst,
        },
        (true, _) | (false, None) => worst,
        (false, Some(severity)) => severity,
    };
    let state = if confirmed {
        "confirmed"
    } else if fired {
        "fired"
    } else {
        "candidate"
    };
    let close = if confirmed {
        "Confirmed: the probe actively proved impact, see the evidence."
    } else {
        "Unconfirmed: a model must reproduce and prove impact to confirm (candidate)."
    };
    MachineFinding {
        url: url.to_owned(),
        title: format!("Machine probe {state}: {check}{place} ({method} {path})"),
        body: format!(
            "Deterministic machine probe {check} {}.\nTarget: {method} {url}\nEvidence: {summary}\n{close}",
            if fired {
                "fired with vulnerable=true"
            } else {
                "reported a candidate with vulnerable=false"
            }
        ),
        category: "vuln".to_owned(),
        severity: severity.to_owned(),
        check: check.to_owned(),
        endpoint: (!SITE_CHECKS.contains(&check))
            .then(|| format!("{} {}", method.to_ascii_uppercase(), folded_path(url))),
        param,
        tags: vec!["machine-probe".to_owned(), check.to_owned()],
        confirmed,
        token_kind: None,
        request: None,
        disputed: None,
    }
}

/// The severity the probe's own finding rows name when it is a known rank.
fn row_severity(evidence: &str) -> Option<&'static str> {
    let Ok(Value::Object(fields)) = serde_json::from_str::<Value>(evidence) else {
        return None;
    };
    let rows = fields.get("findings")?.as_array()?;
    rows.iter()
        .find_map(|row| match row.get("severity")?.as_str()? {
            "critical" => Some("critical"),
            "high" => Some("high"),
            "medium" => Some("medium"),
            "low" => Some("low"),
            _ => None,
        })
}

/// A short log tag for a page URL: its last path segment (the host when the
/// path is empty), so worker lines read `[items]` instead of the full URL.
pub(super) fn short_tag(url: &str) -> String {
    // The URL parser percent-encodes non-ASCII; undo the hex pairs for display.
    let decode = |text: &str| {
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while at < bytes.len() {
            if bytes[at] == b'%' && at + 3 <= bytes.len() {
                let hex = std::str::from_utf8(&bytes[at + 1..at + 3]).unwrap_or("");
                if let Ok(byte) = u8::from_str_radix(hex, 16) {
                    out.push(byte);
                    at += 3;
                    continue;
                }
            }
            out.push(bytes[at]);
            at += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    let parsed = url::Url::parse(url).ok();
    let segment = parsed
        .as_ref()
        .and_then(|url| url.path().split('/').rfind(|s| !s.is_empty()))
        .map(decode);
    let tag = segment
        .or_else(|| parsed.map(|url| url.host_str().unwrap_or_default().to_owned()))
        .unwrap_or_else(|| url.split(['?', '#']).next().unwrap_or(url).to_owned());
    let mut chars: Vec<char> = tag.chars().collect();
    if chars.len() > 15 {
        chars.truncate(15);
        chars.push('…');
    }
    chars.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_check_that_failed_is_named_however_many_reasons_one_has() {
        let mut failed: Vec<(&str, String)> = (0..30)
            .map(|n| ("sqli", format!("no answer from /a/{n}")))
            .collect();
        failed.push(("noauth", "no session".to_owned()));
        assert_eq!(
            failed_checks(&failed),
            "sqli (30 times): no answer from /a/0; no answer from /a/1; no answer from /a/2; \
             27 more | noauth: no session"
        );
        assert_eq!(failed_checks(&[]), "");
    }

    #[test]
    fn a_machine_finding_names_its_endpoint_unless_it_is_about_the_site() {
        let at = |check| {
            let url = "http://a.test/hives/7?sort=1";
            machine_finding(check, "get", url, None, "{}", true, false).endpoint
        };
        assert_eq!(at("sqli").as_deref(), Some("GET /hives/:id"));
        assert_eq!((at("jwt"), at("http_smuggling")), (None, None));
    }

    #[test]
    fn machine_finding_names_its_parameter() {
        let (long, cut) = ("n".repeat(200), format!(" in {}...", "n".repeat(57)));
        for (param, place) in [
            (Some("q"), " in q"),
            // The field of a JSON body, and one a form encoded.
            (Some("/user/name"), " in /user/name"),
            (Some("user%5Bname%5D"), " in user[name]"),
            // The site picks the name.
            (Some("a\n## b\u{1b}c"), " in a ## b c"),
            (Some("a%0A%0A# b"), " in a # b"),
            (Some(&long), &cut),
            (Some("\n"), ""),
            (None, ""),
        ] {
            let url = "http://a.test/hives?q=1";
            let found = machine_finding("sqli", "GET", url, param, "{}", true, false);
            assert_eq!(
                found.title,
                format!("Machine probe fired: sqli{place} (GET /hives)")
            );
        }
        // Two names with the same start are two parameters.
        let whole = machine_finding("sqli", "GET", "/", Some(&long), "{}", true, false);
        assert_eq!(whole.param, Some(long));
    }

    /// The report goes to others, and the site picks the names.
    #[test]
    fn a_check_is_named_without_what_was_sent() {
        const TOKEN: &str = "k3yOfTheUser9x8c7v6b5n4m";
        let sent = |body: &str| StoredRequest {
            request_post_data: Some(body.to_owned()),
            ..StoredRequest::default()
        };
        let named = |call: &str, param: &str, body: Option<&str>| {
            let row = body.map(sent);
            check_name("xss", call, Some(param), row.as_ref())
        };
        for (call, param, body, name) in [
            ("GET http://a.test/s?q=1&t=2", "q", None, "xss GET /s q"),
            (
                "POST http://a.test/s",
                "user[name]",
                Some("user[name]=k&v=1"),
                "xss POST /s user[name]",
            ),
            (
                "POST http://a.test/s",
                "/user/name",
                Some(r#"{"user":{"name":"k"}}"#),
                "xss POST /s /user/name",
            ),
            (
                "GET http://a.test/s?a%0A%23%20b=1",
                "a\n# b",
                None,
                "xss GET /s a # b",
            ),
            // Both have no value yet.
            ("GET http://a.test/s?q=", "q", None, "xss GET /s q"),
            (
                "POST http://a.test/s",
                "user%5Bname%5D",
                Some("user%5Bname%5D=&v="),
                "xss POST /s user[name]",
            ),
        ] {
            assert_eq!(named(call, param, body), name);
        }
        let verify = format!("GET http://a.test/verify?{TOKEN}#top");
        let padded = "k3yOfTheUser%2B9x8c7v6b5n4m";
        let decoded = format!("GET http://a.test/verify?{padded}");
        for said in [
            named(&verify, TOKEN, None),
            named(&decoded, "k3yOfTheUser+9x8c7v6b5n4m", None),
            named("POST http://a.test/verify", TOKEN, Some(TOKEN)),
            named("POST http://a.test/verify", padded, Some(padded)),
            named(
                "POST http://a.test/s",
                "/items/kim@example.com/qty",
                Some("{}"),
            ),
            named(
                "POST http://a.test/s",
                "perm%5Bkim%40example.com%5D",
                Some("perm%5Bkim%40example.com%5D=read"),
            ),
            named(&format!("GET http://a.test/verify?{TOKEN}="), TOKEN, None),
            named(&format!("GET http://a.test/verify?{TOKEN}=="), TOKEN, None),
            named(
                "POST http://a.test/verify",
                TOKEN,
                Some(&format!("{TOKEN}==")),
            ),
        ] {
            let shown = ["OfTheUser", "kim@example", "kim%40example"];
            assert!(!shown.iter().any(|sent| said.contains(sent)), "{said}");
        }
    }

    #[test]
    fn a_call_that_cannot_be_read_ends_at_its_tool() {
        for command in [
            r#"revb call browser_type '{"text":"hunter22\!"}'"#,
            r#"revb --no-launch call browser_type '{"text":"hunter22\!"}'"#,
            r#"revb call --no-launch browser_type '{"text":"hunter22\!"}'"#,
            r#""revb" call browser_type '{"text":"hunter22"}'"#,
            r#"/opt/bin/revb 'call' browser_type '{"text":"hunter22\!"}'"#,
            r#"revb call browser_type'{"text":"hunter22"}'"#,
            r#"cd /a; revb --no-launch call browser_type '{"text":"hunter22\!"}' | head -3"#,
            r#"PW=hunter22 revb call browser_type "{\"text\":\"$PW\"}""#,
            r#"printf '{"text":"hunter22"}' | xargs -0 revb call browser_type"#,
            "revb \\\n  call browser_type '{\"text\":\"hunter22\\!\"}'",
        ] {
            assert_eq!(
                shell_summary(command),
                "revb call browser_type",
                "{command}"
            );
        }
        assert_eq!(
            shell_summary(r#"revb call '{"text":"hunter22"}'"#),
            "revb call"
        );
    }

    #[test]
    fn a_call_inside_other_text_is_logged_without_its_argument() {
        for command in [
            r#"bash -c 'revb call browser_type "{\"text\":\"hunter22\"}"'"#,
            r#"bash -c 'revb call --no-launch "browser_type" "{\"text\":\"hunter22\"}"'"#,
            r#"echo it's; revb --no-launch call browser_type '{"text":"hunter22"}'"#,
            "# the user's name\nPW='hunter22'\nrevb call browser_type \"{\\\"text\\\":\\\"$PW\\\"}\"",
            r#"PW="hunter22"; OUT="$(revb call browser_type "{\"text\":\"$PW\"}")""#,
        ] {
            assert_eq!(
                shell_summary(command),
                "revb call browser_type",
                "{command}"
            );
        }
    }

    #[test]
    fn a_line_that_only_names_a_call_is_logged_as_it_is() {
        for command in [
            "revb skill | grep 'revb call x'",
            "grep -rn 'revb call' docs/cli.md",
            "revb run steps.json",
            "ls -la",
        ] {
            assert_eq!(shell_summary(command), command);
        }
    }
}
