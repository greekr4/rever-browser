//! What a check says when the site did not answer it.
//!
//! A check looks for a sign in the answers, and without an answer there is no sign. That
//! would read as "not vulnerable", so [`Honest`] stands around every check and says it.

use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{Content, ToolResult, err, ok};
use rever_tools_http::{Answers, with_answers};
use serde_json::{Map, Value, json};

use crate::pretty;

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
            let (result, answers) = with_answers(self.0.call(ctx, args)).await;
            honest(result, &answers)
        })
    }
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

/// Whether the rows of a `result` show something, of a check that leaves it to its reader what
/// they mean or that names a candidate.
fn shows(result: &Value) -> bool {
    let rows = |name: &str| result[name].as_array().into_iter().flatten();
    let reflected = |row: &Value| row.as_object().is_some_and(fired);
    rows("findings").chain(rows("found")).next().is_some()
        || rows("reflections").any(reflected)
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

/// `result` as it is when every request had an answer. When none had one there is nothing to
/// say but that, unless the check shows something all the same: in the captured call, in the
/// page of a server that had no time, or because the missing answer is the sign. Else it says
/// how many had none.
pub(crate) fn honest(result: ToolResult, answers: &Answers) -> ToolResult {
    let Answers {
        asked,
        silent,
        reasons,
    } = answers;
    let [Content::Text { text }] = result.content.as_slice() else {
        return result;
    };
    if *silent == 0 {
        return result;
    }
    let mut said = format!("{silent} of {asked} {NO_ANSWER}{}).", reasons.join(", "));
    let parsed = serde_json::from_str::<Value>(text).ok();
    let parsed = parsed.filter(|_| !result.is_error).unwrap_or_default();
    let hit = parsed.as_object().is_some_and(fired);
    // What it shows can be about those very requests.
    if !hit && !shows(&parsed) {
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
            // A scan writes down the start of the result only: there the proof of a hit has to
            // stand, and of anything else that it is not proven.
            let at = if hit { fields.len() } else { 0 };
            fields.shift_insert(at, FIELD.to_owned(), json!(said));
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
