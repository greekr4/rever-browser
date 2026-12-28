//! What the tools sent by themselves, outside of any page, and what came back. The capture
//! has the calls of the pages only, so without this nobody could name the request that shows
//! a weakness: a session that proved one with `replay_request` had nothing to cite.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use rever_core::traffic::StoredRequest;

use crate::caller;

/// How many requests are kept, and how many bytes of their bodies together.
const MAX_ROWS: usize = 2_000;
const MAX_BYTES: usize = 64 * 1024 * 1024;
/// How much of one answer is kept.
const MAX_BODY: usize = 512 * 1024;

/// The kind of a row that is no answer of the site: Rever wrote down what it saw in a page.
pub const SEEN_IN_PAGE: &str = "SeenInPage";

/// The log of one app, in `ctx.state::<SentLog>()`.
#[derive(Default)]
pub struct SentLog(Mutex<Rows>);

#[derive(Default)]
struct Rows {
    /// Oldest first.
    rows: VecDeque<Arc<StoredRequest>>,
    bytes: usize,
    seq: u64,
}

fn weight(row: &StoredRequest) -> usize {
    let len = |body: &Option<String>| body.as_ref().map_or(0, String::len);
    len(&row.request_post_data) + len(&row.response_body)
}

fn cut(body: &mut Option<String>) {
    if let Some(body) = body
        && body.len() > MAX_BODY
    {
        let mut end = MAX_BODY;
        while !body.is_char_boundary(end) {
            end -= 1;
        }
        body.truncate(end);
    }
}

impl SentLog {
    /// Keeps `row` and returns the id to cite it by. `None` for a call of the app itself
    /// and one from outside, which cite nothing.
    pub fn keep(&self, mut row: StoredRequest) -> Option<String> {
        if caller::is_external() || caller::sender().is_none() {
            return None;
        }
        cut(&mut row.response_body);
        cut(&mut row.request_post_data);
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        row.started_at = now.map_or(0, |at| at.as_millis() as u64);
        let mut log = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        log.seq += 1;
        row.request_id = format!("sent-{}", log.seq);
        let id = row.request_id.clone();
        log.bytes += weight(&row);
        log.rows.push_back(Arc::new(row));
        while log.rows.len() > MAX_ROWS || log.bytes > MAX_BYTES && log.rows.len() > 1 {
            let oldest = log.rows.pop_front();
            log.bytes -= oldest.map_or(0, |row| weight(&row));
        }
        Some(id)
    }

    pub fn get(&self, id: &str) -> Option<Arc<StoredRequest>> {
        let log = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        log.rows.iter().find(|row| row.request_id == id).cloned()
    }

    /// Newest first.
    pub fn rows(&self) -> Vec<Arc<StoredRequest>> {
        let log = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        log.rows.iter().rev().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caller::{AgentId, as_external, as_own_agent};

    fn row(body: usize) -> StoredRequest {
        StoredRequest {
            response_body: Some("é".repeat(body / 2)),
            ..StoredRequest::default()
        }
    }

    #[tokio::test]
    async fn a_session_gets_an_id_for_what_it_sent_and_nobody_else_does() {
        let log = SentLog::default();
        let session = || AgentId::own("pid:1:2");
        let id = as_own_agent(session(), async { log.keep(row(4)) }).await;
        assert_eq!(id.as_deref(), Some("sent-1"));
        assert_eq!(
            log.get("sent-1").unwrap().response_body.as_deref(),
            Some("éé")
        );
        assert_eq!(log.keep(row(4)), None);
        assert_eq!(as_external(async { log.keep(row(4)) }).await, None);
        assert_eq!(log.rows().len(), 1);
    }

    #[tokio::test]
    async fn the_oldest_go_when_there_is_too_much() {
        let log = SentLog::default();
        as_own_agent(AgentId::own("pid:1:2"), async {
            // An answer that is cut in the middle of a letter.
            let mut long = row(4);
            long.response_body = Some(format!("a{}", "é".repeat(MAX_BODY)));
            log.keep(long);
            assert_eq!(
                log.get("sent-1")
                    .unwrap()
                    .response_body
                    .as_ref()
                    .unwrap()
                    .len(),
                MAX_BODY - 1
            );
            for _ in 0..MAX_ROWS {
                log.keep(row(2));
            }
        })
        .await;
        assert_eq!(log.rows().len(), MAX_ROWS);
        assert!(log.get("sent-1").is_none() && log.get("sent-2").is_some());
        assert_eq!(log.0.lock().unwrap().bytes, 2 * MAX_ROWS);
        as_own_agent(AgentId::own("pid:1:2"), async {
            for _ in 0..200 {
                log.keep(row(MAX_BODY));
            }
        })
        .await;
        assert_eq!(log.rows().len(), MAX_BYTES / MAX_BODY);
    }
}
