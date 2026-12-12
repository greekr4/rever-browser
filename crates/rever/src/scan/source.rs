//! Passive source evidence for the local API benchmark. No calls or navigation.

use base64::{Engine, engine::general_purpose::STANDARD};
use regex::{Captures, Regex};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// A body is only available to the opt-in local benchmark. It never enters a prompt.
pub(super) fn script(request: &rever_core::traffic::StoredRequest) -> Option<(u64, String)> {
    if request.resource_type != "Script"
        || request.status != Some(200)
        || request.response_body_base64 == Some(true)
    {
        return None;
    }
    let url = url::Url::parse(&request.url).ok()?;
    if url.scheme() != "http"
        || url.host_str() != Some("127.0.0.1")
        || std::env::var("REVER_BENCH_ORIGIN").ok()? != url.origin().ascii_serialization()
    {
        return None;
    }
    let body = request.response_body.as_deref()?;
    (body.len() <= 256 * 1024).then(|| (request.started_at, body.to_owned()))
}

impl super::ScanRun {
    pub(super) fn record_scripts(&mut self, requests: &[super::CapturedRequest]) {
        if self.purpose != super::ScanPurpose::ApiScan || self.run_log.is_none() {
            return;
        }
        for request in requests {
            let Some((start, body)) = &request.script else {
                continue;
            };
            if *start < self.since_ms || self.scripts.len() >= 32 {
                continue;
            }
            let Ok(url) = url::Url::parse(&request.url) else {
                continue;
            };
            if url.origin().ascii_serialization() != self.origin()
                || !self.scripts.insert(url.path().to_owned())
            {
                continue;
            }
            self.record("source_file", json!({"file":url.path()}));
            for (line, key) in candidates(body) {
                self.record(
                    "source_candidate",
                    json!({"file":url.path(),"line":line,"key":key}),
                );
            }
        }
    }
}

/// Recognize literal call sites and simple path templates without running JS.
/// Keep the path only. Dynamic path segments are normalized, never evaluated.
fn candidates(source: &str) -> Vec<(usize, String)> {
    static CONST: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?m)^\s*const\s+(\w+)\s*=\s*['"](/[\w./-]*)['"]"#).unwrap());
    static CALL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?x)
       //[^\n]* | /\*(?s:.*?)\*/ |
       (?P<call>\b(?:api|fetch|post)\s*\( | \.src\s*=)\s*
       (?P<encoded>atob\(\s*)?
       (?:'(?P<s>[^'\n]*)'|"(?P<d>[^"\n]*)"|`(?P<t>[^`\n]*)`)
       (?:\s*,\s*\{\s*method\s*:\s*['"](?P<method>GET|POST|PUT|PATCH|DELETE)['"])?
    "#,
        )
        .unwrap()
    });
    static FIELD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\$\{([^{}]+)\}"#).unwrap());
    let constants: HashMap<_, _> = CONST
        .captures_iter(source)
        .filter_map(|m| Some((m.get(1)?.as_str(), m.get(2)?.as_str())))
        .collect();
    let mut seen = HashSet::new();
    let mut calls = Vec::new();
    let mut offset = 0;
    let mut line = 1;
    for m in CALL.captures_iter(source) {
        let Some(call) = m.name("call") else {
            continue;
        };
        let Some(raw) = m.name("s").or_else(|| m.name("d")).or_else(|| m.name("t")) else {
            continue;
        };
        let mut path = raw.as_str().to_owned();
        if m.name("encoded").is_some() {
            let Some(plain) = STANDARD
                .decode(&path)
                .ok()
                .and_then(|v| String::from_utf8(v).ok())
            else {
                continue;
            };
            path = plain;
        }
        let path = path.split(['?', '#']).next().unwrap_or_default();
        let path = FIELD.replace_all(path, |field: &Captures<'_>| {
            let name = field[1].trim();
            if let Some(value) = constants.get(name) {
                return value.to_string();
            }
            if let Some(value) = name.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
                return value.to_owned();
            }
            "{id}".to_owned()
        });
        if !path.starts_with('/')
            || path.starts_with("//")
            || path.len() > 256
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/.{}_-".contains(&b))
        {
            continue;
        }
        let method = if call.as_str().starts_with("post") {
            "POST"
        } else {
            m.name("method").map_or("GET", |verb| verb.as_str())
        };
        let key = format!("{method} {path}");
        if !seen.insert(key.clone()) {
            continue;
        }
        line += source[offset..call.start()]
            .bytes()
            .filter(|b| *b == b'\n')
            .count();
        offset = call.start();
        calls.push((line, key));
        if calls.len() == 256 {
            break;
        }
    }
    calls
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_scripts_supply_method_path_and_line_without_query_values() {
        let source = r#"const prefix = '/v1';
post('/v1/items', {method:'other'});
api(`${prefix}/items/${row.id}/${'detail'}?q=${text}`, {
    method: 'PUT', body: {}
});
fetch('/v1/archive', { method: 'DELETE' });
script.src = '/v1/status?callback=cb';
api(atob('L3YxL2xpc3Q='));
// api('/v1/comment')
api('//outside.test/elsewhere');
fetch('https://outside.test/list');
api(`${unknown}/data`);
"#;
        assert_eq!(
            candidates(source),
            vec![
                (2, "POST /v1/items".to_owned()),
                (3, "PUT /v1/items/{id}/detail".to_owned()),
                (6, "DELETE /v1/archive".to_owned()),
                (7, "GET /v1/status".to_owned()),
                (8, "GET /v1/list".to_owned()),
            ]
        );
    }
}
