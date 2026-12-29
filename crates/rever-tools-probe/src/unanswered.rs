//! What a check says when the site did not answer it.
//!
//! A check looks for a sign in the answers, and without an answer there is no sign. That
//! would read as "not vulnerable", so [`Honest`] stands around every check and says it.

use std::collections::BTreeSet;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use rever_core::traffic::StoredRequest;
use rever_scope::fence::beyond_a_yes;
use rever_scope::scope::{same_origin, scope_block_for_url};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{Content, ToolResult, err, ok};
use rever_tools_http::{Answers, SILENCE, send_aside, with_answers};
use serde_json::{Map, Value, json};
use url::Url;

use crate::args::text;
use crate::csrf::is_session_cookie_name;
use crate::idor::{header, partition_cookie_header};
use crate::pretty;
use crate::race::does_something;
use crate::refused_path::is_sign_in;
use crate::shown_where::{addresses, plainly};

/// Stands in what a check says about requests without an answer, and in nothing else.
const NO_ANSWER: &str = "requests had no answer (";

/// The field of a result that says it.
const FIELD: &str = "unanswered";

/// Whether the error `why` of a check says that the site did not answer.
pub fn is_unanswered(why: &str) -> bool {
    why.contains(NO_ANSWER)
}

/// What the `result` of a check says about requests without an answer, when it had any.
pub fn unanswered_in(result: &str) -> Option<String> {
    let result = serde_json::from_str::<Value>(result).ok()?;
    result[FIELD].as_str().map(str::to_owned)
}

/// The check inside, which cannot take silence for an answer.
pub(crate) struct Honest<T>(pub(crate) T);

impl<T: Tool> Tool for Honest<T> {
    fn def(&self) -> ToolDef {
        self.0.def()
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            let (result, mut answers) = with_answers(self.0.call(ctx, args.clone())).await;
            let said = said_in(&result);
            let nothing_else = answers.refused + answers.silent == answers.asked;
            // What shows something needs no plain call, and a stop in that moment would make a
            // finished hit look as if the check had not run.
            let open = answers.refused > 0 && nothing_else && !shows(&said);
            if open && turned_away(ctx, &args, &said).await {
                answers.silent = answers.asked;
                answers.reasons.push(SILENCE[6]);
            }
            honest(result, &answers)
        })
    }
}

/// Whether the 403 that a site had for all that the check sent may not be about the check: a plain
/// call that worked before is turned away too. Then a firewall stands in front of the site or the
/// login is over, and nobody knows what the site does with what the check sent.
///
/// The captured call is that plain call when it is a GET. One that writes is not sent once more
/// for this: the newest page that was captured with the same login is asked with that login. When
/// there is none, nobody knows more than before.
// shortcut: a firewall that lets the plain call pass and stops only payloads or writes is not
// seen, and neither is a login that ended when that page opens without one or shows the form for
// signing in at its own address. Nothing found reads as before there. Tell them apart when a
// check can name who refused.
async fn turned_away(ctx: &ToolContext, args: &Value, said: &Value) -> bool {
    let (id, base) = (text(args, "requestId"), text(args, "baseUrl"));
    let (seen, mut rows) = {
        let traffic = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
        let seen = id.and_then(|id| traffic.get(id)).cloned().map(Arc::new);
        (seen, traffic.live_snapshot())
    };
    let own = seen
        .as_ref()
        .is_some_and(|seen| seen.method.eq_ignore_ascii_case("GET"));
    let writes = seen.is_some() && !own;
    // The check has sent the captured call itself. A page that is chosen here would do what its
    // address says once for each check that is refused.
    let may_ask = move |url: &str| {
        scope_block_for_url(Some(url)).is_none()
            && beyond_a_yes("GET", url).is_none()
            && (own || !does_something(url))
    };
    let newest = |rows: &[Arc<StoredRequest>]| {
        let mut pages = addresses(rows, &[], None).into_iter();
        pages.find(|(url, _)| may_ask(url.as_str()))
    };
    let page = match (&seen, base) {
        // What the site refused before it refuses now. That is an answer. And a plain call does
        // not say what becomes of a socket (101): websocket_probe opens the captured one itself.
        (Some(seen), _) if !matches!(seen.status, Some(200..400)) => None,
        (Some(seen), _) if own => {
            let url = Url::parse(&seen.url).ok();
            let url = url.filter(|url| may_ask(url.as_str()));
            url.map(|url| (url, seen.clone()))
        }
        (Some(seen), _) => {
            rows.retain(|row| same_login(row, seen));
            newest(&rows)
        }
        (None, Some(base)) => {
            rows.retain(|row| same_origin(&row.url, base));
            newest(&rows)
        }
        // shown_where asks only for pages that worked before, but for those of an item that it
        // put into their address itself.
        (None, None) => return said["asked"].is_u64() && said["item"].is_null(),
    };
    let Some((url, row)) = page else {
        return false;
    };
    let cookies = match &seen {
        Some(seen) => header_of(seen, "cookie"),
        None => partition_cookie_header(ctx, url.as_str()).await,
    };
    // Where the site asks for a login the question is answered.
    let passes = move |next: &str| may_ask(next) && !(writes && is_sign_in(next));
    let page = plainly(&url, &row, cookies.as_deref());
    let answer = send_aside(&page, PLAIN_LIMIT, passes).await;
    let refused = match writes {
        true => matches!(answer.status, 401 | 403) || answer.redirect().is_some_and(is_sign_in),
        false => answer.status == 403,
    };
    refused && answer.error.is_none()
}

/// How long the plain call may take.
const PLAIN_LIMIT: Duration = Duration::from_secs(15);

fn header_of(row: &StoredRequest, name: &str) -> Option<String> {
    header(row.request_headers.as_ref()?, name)
}

/// Whether two calls went to the same origin with the same login: the same `Authorization` and the
/// same session cookies. Another cookie can change with each call, so all of them count only where
/// no name tells which one is the session.
// shortcut: a login in another header (X-Auth-Token) is not compared, and a site that gives its
// session cookie a new value with each answer has no such page. Read more when a site needs it.
fn same_login(one: &StoredRequest, other: &StoredRequest) -> bool {
    let session = |cookies: &Option<String>| -> BTreeSet<String> {
        let pairs = cookies.iter().flat_map(|all| all.split(';')).map(str::trim);
        let named = |pair: &&str| {
            let name = pair.split_once('=').map(|(name, _)| name);
            name.is_some_and(is_session_cookie_name)
        };
        pairs.filter(named).map(str::to_owned).collect()
    };
    let (cookies, others) = (header_of(one, "cookie"), header_of(other, "cookie"));
    let known = session(&cookies);
    same_origin(&one.url, &other.url)
        && header_of(one, "authorization") == header_of(other, "authorization")
        && known == session(&others)
        && (!known.is_empty() || cookies == others)
}

/// Whether the `fields` of a result say that the check fired: one of them is `true`. `ok` and
/// `sent` say that the tool ran, the `fired` of race_probe that its burst went out, and the
/// two of path_write_probe which of its notes the page showed.
pub fn fired(fields: &Map<String, Value>) -> bool {
    let step = |key: &str| matches!(key, "ok" | "sent" | "fired" | "plainSeen" | "travSeen");
    fields
        .iter()
        .any(|(key, value)| *value == true && !step(key))
}

/// What a `result` says, and nothing for an error.
fn said_in(result: &ToolResult) -> Value {
    match result.content.as_slice() {
        [Content::Text { text }] if !result.is_error => {
            serde_json::from_str(text).unwrap_or_default()
        }
        _ => Value::Null,
    }
}

/// Whether a `result` shows something: the check fired, or it has rows and leaves it to its
/// reader what they mean, or it names a candidate.
fn shows(result: &Value) -> bool {
    let rows = |name: &str| result[name].as_array().into_iter().flatten();
    let hit = |row: &Value| row.as_object().is_some_and(fired);
    hit(result)
        || rows("findings").chain(rows("found")).next().is_some()
        || rows("reflections").any(hit)
        || result.as_array().is_some_and(|rows| differ(rows))
}

/// Whether the answers to the payloads of lfi_probe, one of `rows` each, are not all the same
/// page. One alone has nothing beside it, so its reader decides.
fn differ(rows: &[Value]) -> bool {
    let bodies = rows.iter().filter(|row| row["length"] != 0);
    let mut bodies = bodies.map(|row| (&row["length"], &row["preview"]));
    let first = bodies.next();
    first.is_some() && (rows.len() == 1 || bodies.any(|body| Some(body) != first))
}

/// Writes into the `fields` of a result `why` nobody can tell all of it, in the place of what
/// stood there before. A scan writes down the start of the result only: there the proof of a hit
/// has to stand, and of anything else that it is not proven.
pub(crate) fn untold_in(fields: &mut Map<String, Value>, why: &str) {
    fields.shift_remove(FIELD);
    let at = if fired(fields) { fields.len() } else { 0 };
    fields.shift_insert(at, FIELD.to_owned(), json!(why));
}

/// `result` as it is when every request had an answer. When none had one there is nothing to
/// say but that, unless the check shows something all the same: in the captured call, in the
/// page of a server that had no time, or because the missing answer is the sign. Else it says
/// how many had none.
pub(crate) fn honest(result: ToolResult, answers: &Answers) -> ToolResult {
    let Answers {
        asked,
        silent,
        reasons,
        ..
    } = answers;
    let [Content::Text { text }] = result.content.as_slice() else {
        return result;
    };
    if *silent == 0 {
        return result;
    }
    let mut said = format!("{silent} of {asked} {NO_ANSWER}{}).", reasons.join(", "));
    let parsed = said_in(&result);
    // What it shows can be about those very requests.
    if !shows(&parsed) {
        if silent == asked {
            return err(format!(
                "Could not tell: {said} That is no finding and no all-clear. Ask again when the site answers."
            ));
        }
        said.push_str(" Nothing here is about what they asked.");
    }
    match parsed {
        Value::Object(mut fields) => {
            if let Some(verdict) = fields.get_mut("verdict")
                && *verdict == "not_vulnerable"
            {
                *verdict = json!("inconclusive");
            }
            untold_in(&mut fields, &said);
            ok(pretty(&Value::Object(fields)))
        }
        Value::Array(mut rows) => {
            rows.insert(0, json!({ FIELD: said }));
            ok(pretty(&Value::Array(rows)))
        }
        _ => err(format!("{said} {text}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is said of a check that got no answer to `silent` of its 4 requests.
    fn said(result: Value, silent: usize) -> (bool, String) {
        let answers = Answers {
            asked: 4,
            silent,
            refused: 0,
            reasons: vec!["no answer in time"],
        };
        let result = honest(ok(result.to_string()), &answers);
        let [Content::Text { text }] = result.content.as_slice() else {
            panic!("{:?}", result.content);
        };
        (result.is_error, text.clone())
    }

    #[test]
    fn a_proof_stands_in_front_of_the_missing_answers_and_nothing_denies_it() {
        let count = "4 of 4 requests had no answer (no answer in time).";
        // Two requests that hang are the proof of the first one.
        for hit in [
            json!({ "vulnerable": true, "findings": [{ "note": "both hung" }] }),
            json!({ "cmdi": true, "note": "evaluated" }),
        ] {
            let (is_error, text) = said(hit.clone(), 4);
            assert!(!is_error, "{text}");
            let fields: Map<String, Value> = serde_json::from_str(&text).unwrap();
            assert_eq!(
                fields.iter().next_back().unwrap(),
                (&FIELD.to_owned(), &json!(count))
            );
            let proof = fields.into_iter().filter(|(key, _)| key != FIELD);
            assert_eq!(Value::Object(proof.collect()), hit);
        }
        // What is not proven says so first.
        let candidate = json!({ "vulnerable": false, "findings": [{ "status": "candidate" }] });
        let (_, text) = said(candidate, 4);
        let fields: Map<String, Value> = serde_json::from_str(&text).unwrap();
        assert_eq!(
            fields.iter().next().unwrap(),
            (&FIELD.to_owned(), &json!(count))
        );
    }

    /// The login of a write goes to its own host only, and to a page that had this login.
    #[test]
    fn a_page_has_the_login_of_a_write_by_its_origin_and_its_session_cookies() {
        let call = |url: &str, headers: &[(&str, &str)]| StoredRequest {
            url: url.to_owned(),
            request_headers: Some(
                headers
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
            ),
            ..StoredRequest::default()
        };
        let api = "https://api.example.test/account";
        let write = call(api, &[("Cookie", "n=1; sid=a")]);
        for (url, cookie, same) in [
            ("https://api.example.test/me", "sid=a; n=2", true),
            ("https://www.example.test/me", "n=1; sid=a", false),
            ("http://api.example.test/me", "n=1; sid=a", false),
            ("https://api.example.test:8443/me", "n=1; sid=a", false),
            ("https://api.example.test/me", "n=1; sid=b", false),
            ("https://api.example.test/me", "n=1; sid=a; token=t", false),
            ("https://api.example.test/me", "n=1", false),
        ] {
            let page = call(url, &[("cookie", cookie)]);
            assert_eq!(same_login(&page, &write), same, "{url} {cookie}");
        }
        let token = [("Authorization", "Bearer a")];
        let other = [("Authorization", "Bearer b")];
        for (one, two, same) in [
            // No name tells the session, so each cookie can be it.
            (&[("Cookie", "n=1")][..], &[("Cookie", "n=1")][..], true),
            (&[("Cookie", "n=1")], &[("Cookie", "n=2")], false),
            (&[("Cookie", "n=1")], &[], false),
            (&[], &[], true),
            (&token, &token, true),
            (&token, &other, false),
            (&token, &[], false),
        ] {
            assert_eq!(
                same_login(&call(api, one), &call(api, two)),
                same,
                "{one:?} {two:?}"
            );
        }
    }

    #[test]
    fn a_result_that_shows_nothing_is_never_a_hit() {
        let row = |length: usize, preview: &str| json!({ "length": length, "preview": preview });
        for quiet in [
            json!({ "vulnerable": false, "verdict": "not_vulnerable", "ok": true }),
            json!({ "arbitraryWrite": false, "plainSeen": true, "travSeen": true }),
            json!({ "vulnerable": false, "fired": true }),
            json!({ "count": 1, "reflections": [{ "reflectedRaw": false }] }),
            json!({ "found": [], "nowhere": ["zq"] }),
            // The page of a server that has no time, and no page at all.
            json!([row(4, "busy"), row(4, "busy"), row(0, "")]),
        ] {
            let (is_error, text) = said(quiet.clone(), 4);
            assert!(is_error && text.starts_with("Could not tell: "), "{text}");
            let (is_error, text) = said(quiet, 1);
            assert!(!is_error && !text.contains("not_vulnerable"), "{text}");
            assert!(
                text.contains("Nothing here is about what they asked."),
                "{text}"
            );
        }
        for shown in [
            json!({ "reflections": [{ "reflectedRaw": false, "reflectedUrlEncoded": true }] }),
            json!({ "found": [{ "value": "zq" }] }),
            json!([row(4, "busy"), row(9, "root:x:0:")]),
            json!([row(9, "root:x:0:")]),
        ] {
            let (is_error, text) = said(shown, 4);
            assert!(!is_error && !text.contains("Nothing here"), "{text}");
        }
    }
}
