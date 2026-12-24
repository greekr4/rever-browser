//! Confirm SQL injection at a
//! request parameter. Fires a bare-quote payload (see [`db_error`] for the errors
//! that count) and a nonce arithmetic boolean pair (`z..z' OR a*b=ab-- -` vs `=ab+1`): the pair is confirmed only
//! when the answers follow the condition each time it is asked, i.e. the
//! server evaluated the arithmetic (an echo or a new id proves nothing).

use std::sync::PoisonError;
use std::time::Duration;

use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{build_request_spec, restore_marker, send};
use serde_json::{Value, json};

use crate::answers::Rounds;
use crate::args::{text, validate};
use crate::common::{
    apply_payload, form_slot_to_marker, has_marker, is_form_urlencoded, param_value, pick_prime,
    query_has, random_nonce, url_slot_to_marker,
};
use crate::db_error::{self, Comes};
use crate::{pretty, schema};

const SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// How many requests one check may take.
const MOST: usize = 9;

/// A condition payload: the same text but for the compared number, so that the server has
/// to work it out to tell the true one from the false one. `number` is the captured value
/// of a parameter that stands in the query without quotes: it stays, so the condition can
/// only take its row away.
fn condition(
    a: u32,
    b: u32,
    nonce: &str,
    number: Option<&str>,
    pair: usize,
    truth: bool,
) -> String {
    let product = a * b + if truth { 0 } else { 1 + pair as u32 };
    match number {
        Some(number) => format!("{number} AND {a}*{b}={product}"),
        None => format!("{nonce}' OR {a}*{b}={product}-- -"),
    }
}

pub struct SqliProbe;

impl Tool for SqliProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "sqli_probe",
            "Confirm SQL injection at a request parameter. Fires a bare-quote payload (error-based: an error that names a database or driver or has the exact form of one, that comes with the quote each time and not without it) and, when that proves nothing, a nonce arithmetic boolean pair (`z..z' OR 2*3=6-- -` vs `=7`, or `5 AND 2*3=6` when an error that the captured answer does not have comes with any text in the place of a number, and then the quoted pair too when that shows nothing and the page does not change by itself). When the two answers differ the pair is asked twice more with new numbers: it is confirmed only when the difference follows the condition every time, i.e. the server evaluated the arithmetic. An echo, a new id or a time proves nothing. At most 9 requests. Pass param=<query or form field name> and the tool marks the slot itself. Login/search form fields are the classic carriers. A positive result is data-exfiltration class; record as critical.",
            schema(
                json!({
                    "requestId": { "type": "string" },
                    "param": { "type": "string", "description": "Query or form field that carries the value (e.g. \"username\") — the tool marks it with § itself" },
                    "a": { "type": "integer", "description": "First factor (test determinism; default random prime)" },
                    "b": { "type": "integer", "description": "Second factor (default random prime)" }
                }),
                &["requestId"],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            let request_id = text(&args, "requestId").unwrap_or_default().to_owned();
            let param = text(&args, "param").map(str::to_owned);
            let a = args
                .get("a")
                .and_then(Value::as_u64)
                .map(|n| n as u32)
                .unwrap_or_else(pick_prime);
            let b = args
                .get("b")
                .and_then(Value::as_u64)
                .map(|n| n as u32)
                .unwrap_or_else(pick_prime);
            let nonce = random_nonce();

            let (mut base, captured) = {
                let store = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                let base = match build_request_spec(&store, Some(&request_id), None) {
                    Ok(spec) => restore_marker(spec),
                    Err(error) => return err(error),
                };
                (base, db_error::captured_answer(&store, &request_id))
            };

            let number = param
                .as_deref()
                .and_then(|param| param_value(&base.url, base.body.as_deref(), param))
                .filter(|value| value.parse::<u64>().is_ok());
            if let Some(param) = &param {
                if query_has(&base.url, param) {
                    base.url = url_slot_to_marker(&base.url, param);
                } else {
                    base.body = Some(form_slot_to_marker(
                        base.body.as_deref().unwrap_or(""),
                        param,
                    ));
                }
            }
            if !has_marker(&base) {
                return err(
                    "no injectable slot: pass param=<query or form field name> (e.g. param: \"username\") or stage a request with a literal § marker first",
                );
            }

            let form_body = is_form_urlencoded(&base);
            let mut results: Vec<Value> = Vec::new();
            let mut contexts: Vec<&str> = Vec::new();
            let spec = |text: &str| Ok(apply_payload(&base, text, form_body));
            // The ways the value may stand in the query, each with the number it keeps.
            let mut ways = Vec::new();
            match db_error::when(
                "'",
                &nonce,
                &db_error::SQL,
                &captured,
                SEND_TIMEOUT,
                spec,
                &mut results,
            )
            .await
            {
                Ok(Comes::WithBreaker) => contexts.push("error"),
                Ok(Comes::WithAnyText(text, out)) if number.is_some() => {
                    ways.push((number.as_deref(), Rounds::default()));
                    // A database that a page names is no sign that quotes are missing.
                    ways.push((None, Rounds::after_false(&text, &out)));
                }
                Ok(Comes::WithAnyText(..) | Comes::Never) => ways.push((None, Rounds::default())),
                Err(error) => return err(error),
            }

            let mut difference = None;
            let mut first = Some((a, b, nonce));
            // An error that is proven has no ways left to ask.
            for (number, mut rounds) in ways {
                // shortcut: a page that changes by itself takes a request more for the first
                // way, and then the second one does not fit. Ask it when more are allowed.
                if difference.is_some() || results.len() + rounds.most() > MOST {
                    break;
                }
                let mut texts = Vec::new();
                while let Some((pair, truth)) = rounds.next() {
                    // New for each pair, so that no answer can be a copy of an earlier one.
                    if texts.len() == pair {
                        let new = || (pick_prime(), pick_prime(), random_nonce());
                        texts.push(first.take().unwrap_or_else(new));
                    }
                    let (a, b, nonce) = &texts[pair];
                    let payload = condition(*a, *b, nonce, number, pair, truth);
                    let out = send(&apply_payload(&base, &payload, form_body), SEND_TIMEOUT).await;
                    results.push(json!({
                        "context": if truth { "bool-true" } else { "bool-false" },
                        "status": out.status,
                        "preview": db_error::preview(&db_error::SQL, &out.body),
                    }));
                    rounds.answered(truth, &[&payload], &out);
                }
                difference = rounds.verdict();
            }
            if difference.is_some() {
                contexts.push("boolean");
            }

            let sqli = !contexts.is_empty();
            let note = if sqli {
                "SQL injection confirmed (a database error that comes only with the quote, or an answer that followed the condition three times) — data exfiltration class, record as critical."
            } else {
                "No database error that comes only with the quote and no answer that follows the condition; the value likely does not reach a query unsafely."
            };
            ok(pretty(&json!({
                "sqli": sqli,
                "contexts": contexts,
                // The place of the answer that followed the condition.
                "difference": difference,
                "note": note,
                "results": results,
            })))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_condition_of_a_number_keeps_the_number() {
        let of = |truth| condition(101, 103, "zXYZz", Some("5"), 0, truth);
        assert_eq!(of(true), "5 AND 101*103=10403");
        assert_eq!(of(false), "5 AND 101*103=10404");
    }

    #[test]
    fn a_condition_differs_from_its_twin_only_in_the_compared_number() {
        assert_eq!(
            condition(101, 103, "zXYZz", None, 0, true),
            "zXYZz' OR 101*103=10403-- -"
        );
        assert_eq!(
            condition(101, 103, "zXYZz", None, 0, false),
            "zXYZz' OR 101*103=10404-- -"
        );
        // An even and an odd miss, so that the answers cannot follow that either.
        assert_eq!(
            condition(101, 103, "zXYZz", None, 1, false),
            "zXYZz' OR 101*103=10405-- -"
        );
    }
}
