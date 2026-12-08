//! `race_probe` — race-condition / TOCTOU probe. Fires N identical copies of a
//! captured state-changing request as close to simultaneously as the engine
//! allows, then decides from the set of responses whether a single-use action
//! was applied more than once (coupon double-spend, gift-card reuse, balance
//! transfer/withdraw, vote inflation, limited-stock purchase).
//!
//! The concurrent burst reuses [`rever_tools_http::fuzz::burst_parallel`], the
//! same parallel-send core as `burst_send`, so no HTTP is reimplemented and
//! every request still funnels through the fence-gated `send`.
//!
//! SAFETY: the active burst is genuinely intrusive (it repeats a state-changing
//! action), so it fires ONLY when the target is loopback or a lab host — the
//! same `aggressive` gate `idor_probe` / `raw_http` use. On any other target the
//! probe sends nothing and only records a candidate note.

use std::time::Duration;

use rever_scope::fence::{is_lab_host, is_loopback_host};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::fuzz::burst_parallel;
use rever_tools_http::{build_request_spec, restore_marker};
use serde_json::{Value, json};

use crate::args::{text, validate};
use crate::{pretty, schema};

const BURST_TIMEOUT: Duration = Duration::from_secs(15);
/// Default burst size: enough copies to win a typical race window, still a probe
/// and not a load test.
const DEFAULT_N: usize = 15;
/// Hard cap on the burst — a probe never floods even a lab target.
const MAX_N: usize = 20;

/// Path / body tokens that mark a state-changing action meant to happen at most
/// once per request, where a concurrent double-apply is the bug. Deliberately
/// narrow: `race_probe` must not attach to every POST.
const SENSITIVE: &[&str] = &[
    "redeem", "coupon", "voucher", "giftcard", "promo", "claim", "vote", "upvote", "purchase",
    "checkout", "transfer", "withdraw", "payout", "apply", "referral", "invite",
];

/// Whether `race_probe` should attach to this endpoint: a state-changing method
/// whose path or body names an idempotency-sensitive action.
pub fn is_race_sensitive(method: &str, url: &str, body: Option<&str>) -> bool {
    if !matches!(
        method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH" | "DELETE"
    ) {
        return false;
    }
    let path = url.to_ascii_lowercase();
    let body = body.unwrap_or_default().to_ascii_lowercase();
    SENSITIVE
        .iter()
        .any(|token| path.contains(token) || body.contains(token))
}

/// One response from the burst, reduced to what the decision reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaceResp {
    pub status: u16,
    pub body: String,
}

/// The verdict over the whole burst.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaceVerdict {
    pub vulnerable: bool,
    pub successes: usize,
    pub rejects: usize,
    pub distinct_success_bodies: usize,
    pub note: String,
}

fn is_success(status: u16) -> bool {
    (200..300).contains(&status)
}

fn is_reject(status: u16) -> bool {
    (400..500).contains(&status)
}

/// A whitespace-stripped head of the body — tells two created resources apart
/// without being fooled by formatting (same idea as `idor`'s fingerprint).
fn fingerprint(body: &str) -> String {
    body.chars()
        .filter(|c| !c.is_whitespace())
        .take(200)
        .collect()
}

/// Decide the race from the burst. A single-use action should succeed at most
/// once under a concurrent burst; two or more successes mean the server applied
/// it more than once (TOCTOU). The narrow attach matcher is what keeps a merely
/// idempotent endpoint from reaching this decision.
pub fn race_decision(responses: &[RaceResp]) -> RaceVerdict {
    let successes = responses.iter().filter(|r| is_success(r.status)).count();
    let rejects = responses.iter().filter(|r| is_reject(r.status)).count();
    let distinct_success_bodies = responses
        .iter()
        .filter(|r| is_success(r.status))
        .map(|r| fingerprint(&r.body))
        .collect::<std::collections::BTreeSet<_>>()
        .len();

    let verdict = |vulnerable, note: String| RaceVerdict {
        vulnerable,
        successes,
        rejects,
        distinct_success_bodies,
        note,
    };

    if responses.len() < 2 {
        return verdict(
            false,
            "Fewer than 2 concurrent requests so a race cannot be judged.".to_owned(),
        );
    }
    if successes >= 2 {
        let note = if rejects >= 1 {
            format!(
                "Of {} concurrent requests {successes} succeeded with 2xx and {rejects} were rejected. The server intends a single-use limit but missed it under the race so the single-run action was applied more than once (TOCTOU). The repeated successes are the evidence.",
                responses.len()
            )
        } else {
            format!(
                "Of {} concurrent requests {successes} succeeded with 2xx and none was rejected: the single-use guard lost the race completely. Cross-check the repeated application against the balance or stock or counter.",
                responses.len()
            )
        };
        return verdict(true, note);
    }
    if successes == 1 {
        return verdict(
            false,
            "Exactly 1 request succeeded with 2xx. The server serialized the concurrent requests correctly so no race was found.".to_owned(),
        );
    }
    verdict(
        false,
        "No request succeeded with 2xx. The replay failed (expired session or wrong requestId) or the endpoint did not perform the action: inconclusive.".to_owned(),
    )
}

pub struct RaceProbe;

impl Tool for RaceProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "race_probe",
            "Confirm a race condition / TOCTOU at a single-use state-changing endpoint (coupon double-spend, gift-card reuse, balance transfer/withdraw, vote inflation, limited-stock purchase). Fires N identical copies of the captured request in parallel through the fence-gated sender (the same concurrent-send core as burst_send), then decides deterministically: a single-use action should succeed AT MOST ONCE under a concurrent burst, so two or more 2xx successes mean the server applied it more than once — race confirmed, with the per-response proof. INTRUSIVE: it repeats a state-changing action, so the active burst runs ONLY against loopback / lab hosts (mark your owned target a lab host). On any other target it sends nothing and records a candidate note instead.",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured state-changing request (POST/PUT/PATCH/DELETE) for a single-use action" },
                    "n": { "type": "integer", "description": "Copies to fire in parallel (default 15, max 20)" }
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
            let n = args["n"]
                .as_u64()
                .map(|n| (n as usize).clamp(2, MAX_N))
                .unwrap_or(DEFAULT_N);

            let spec = {
                let store = ctx
                    .traffic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match build_request_spec(&store, Some(&request_id), None) {
                    Ok(spec) => restore_marker(spec),
                    Err(error) => return err(error),
                }
            };

            // The fence that makes this safe: fire the burst only at a target we
            // own (loopback or a declared lab host). Elsewhere record a candidate
            // and send nothing — the active double-apply test must not touch a
            // production target.
            if !is_loopback_host(&spec.url) && !is_lab_host(&spec.url) {
                return ok(pretty(&json!({
                    "vulnerable": false,
                    "fired": false,
                    "note": "race condition unverified: concurrent burst skipped on a production target",
                    "target": spec.url,
                })));
            }

            let outcomes = burst_parallel(&spec, n, n, BURST_TIMEOUT).await;
            let responses: Vec<RaceResp> = outcomes
                .iter()
                .map(|(_, out)| RaceResp {
                    status: out.status,
                    body: out.body.clone(),
                })
                .collect();
            let verdict = race_decision(&responses);

            let results: Vec<Value> = outcomes
                .iter()
                .map(|(offset, out)| {
                    json!({
                        "status": out.status,
                        "length": out.body.len(),
                        "durationMs": out.elapsed_ms,
                        "startedOffsetMs": offset,
                        "error": out.error,
                    })
                })
                .collect();

            ok(pretty(&json!({
                "vulnerable": verdict.vulnerable,
                "fired": true,
                "note": verdict.note,
                "fired_count": responses.len(),
                "successes": verdict.successes,
                "rejects": verdict.rejects,
                "distinctSuccessBodies": verdict.distinct_success_bodies,
                "results": results,
            })))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, body: &str) -> RaceResp {
        RaceResp {
            status,
            body: body.to_owned(),
        }
    }

    #[test]
    fn sensitive_matches_only_state_changing_single_use_actions() {
        assert!(is_race_sensitive(
            "POST",
            "http://x/api/coupon/redeem",
            None
        ));
        assert!(is_race_sensitive(
            "PUT",
            "http://x/api/wallet/transfer",
            None
        ));
        assert!(is_race_sensitive("POST", "http://x/api/votes", None));
        // Matched via the body when the path is generic.
        assert!(is_race_sensitive(
            "POST",
            "http://x/api/action",
            Some("{\"type\":\"withdraw\",\"amount\":5}")
        ));
    }

    #[test]
    fn sensitive_rejects_safe_methods_and_plain_posts() {
        // A GET is never state-changing, even on a sensitive path.
        assert!(!is_race_sensitive(
            "GET",
            "http://x/api/coupon/redeem",
            None
        ));
        // A plain login / profile POST is not single-use-sensitive.
        assert!(!is_race_sensitive("POST", "http://x/api/login", None));
        assert!(!is_race_sensitive(
            "POST",
            "http://x/api/profile",
            Some("name=bob")
        ));
    }

    #[test]
    fn race_confirmed_when_two_or_more_succeed_with_some_rejected() {
        let mut responses = vec![resp(200, "{\"ok\":true,\"id\":1}"); 2];
        responses.extend(vec![resp(409, "{\"error\":\"already used\"}"); 13]);
        let verdict = race_decision(&responses);
        assert!(verdict.vulnerable);
        assert_eq!(verdict.successes, 2);
        assert_eq!(verdict.rejects, 13);
        assert!(verdict.note.contains("TOCTOU"));
    }

    #[test]
    fn race_confirmed_when_every_request_succeeds_guard_never_fired() {
        let responses = vec![resp(200, "{\"applied\":true}"); 10];
        let verdict = race_decision(&responses);
        assert!(verdict.vulnerable);
        assert_eq!(verdict.successes, 10);
        assert_eq!(verdict.rejects, 0);
        assert!(verdict.note.contains("Cross-check"));
    }

    #[test]
    fn no_race_when_exactly_one_succeeds_and_rest_rejected() {
        let mut responses = vec![resp(200, "{\"ok\":true}")];
        responses.extend(vec![resp(409, "conflict"); 14]);
        let verdict = race_decision(&responses);
        assert!(!verdict.vulnerable);
        assert_eq!(verdict.successes, 1);
        assert_eq!(verdict.rejects, 14);
    }

    #[test]
    fn inconclusive_when_nothing_succeeds() {
        let responses = vec![resp(401, "unauthorized"); 15];
        let verdict = race_decision(&responses);
        assert!(!verdict.vulnerable);
        assert_eq!(verdict.successes, 0);
        assert!(verdict.note.contains("inconclusive"));
    }

    #[test]
    fn inconclusive_with_fewer_than_two_responses() {
        let verdict = race_decision(&[resp(200, "x")]);
        assert!(!verdict.vulnerable);
        assert_eq!(verdict.successes, 1);
        assert!(verdict.note.contains("Fewer than 2"));
    }

    #[test]
    fn distinct_success_bodies_counts_unique_created_resources() {
        let responses = vec![
            resp(201, "{\"id\":\"aaa\"}"),
            resp(201, "{ \"id\": \"aaa\" }"),
            resp(201, "{\"id\":\"bbb\"}"),
        ];
        let verdict = race_decision(&responses);
        assert!(verdict.vulnerable);
        // Whitespace is ignored, so the first two fingerprint the same.
        assert_eq!(verdict.distinct_success_bodies, 2);
    }
}
