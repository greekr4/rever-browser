//! App-side ownership verification: the read-only network step that promotes an
//! external host into the fence's verified-owned set.
//!
//! The store, the exact-host keying, the challenge token and the pure match
//! checks live in [`rever_scope::owned`]. This module only fetches: a plain GET
//! of the well-known file, or a DNS TXT lookup over DNS-over-HTTPS. Neither sends
//! a probe payload; both are ordinary reads, and a mismatch adds nothing.

use std::time::Duration;

use rever_scope::owned::{VerifyMethod, body_proves_token, txt_proves_token, well_known_url};

/// How long a verification fetch may take before it gives up.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// The most of the well-known file we read; the token is 32 bytes.
const MAX_BODY: usize = 64 * 1024;
/// A generic client name: the verification fetch carries no user or app identity.
const USER_AGENT: &str = "rever-verify/1";
/// DNS-over-HTTPS JSON endpoint for the TXT lookup. A plain DNS resolver would
/// do the same; DoH avoids a native resolver dependency and is read-only.
const DOH_ENDPOINT: &str = "https://dns.google/resolve";

/// What a verification attempt found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// The published token matched: the host may be added to the owned set.
    Verified,
    /// The fetch worked but the token was not found (not published yet, or wrong).
    TokenNotFound,
    /// The fetch itself failed (host unreachable, DNS error, TLS error): the locale key of
    /// the reason, and what goes into its `{error}`.
    Failed(&'static str, String),
}

/// Fetch the proof `method` expects for `host` and check it carries `token`.
/// Blocking: call it off the UI thread. `host` is an exact-host key or a URL.
pub fn verify(host: &str, token: &str, method: VerifyMethod) -> VerifyOutcome {
    match method {
        VerifyMethod::WellKnown => match well_known_get(host) {
            Ok(body) if body_proves_token(&body, token) => VerifyOutcome::Verified,
            Ok(_) => VerifyOutcome::TokenNotFound,
            Err((key, error)) => VerifyOutcome::Failed(key, error),
        },
        VerifyMethod::DnsTxt => match doh_txt(host) {
            Ok(records) if txt_proves_token(&records, token) => VerifyOutcome::Verified,
            Ok(_) => VerifyOutcome::TokenNotFound,
            Err((key, error)) => VerifyOutcome::Failed(key, error),
        },
    }
}

/// [`VerifyOutcome::Failed`] before it is one.
type Failure = (&'static str, String);

fn unread(error: reqwest::Error) -> Failure {
    ("scan.trust.failed", error.to_string())
}

fn client() -> Result<reqwest::blocking::Client, Failure> {
    reqwest::blocking::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .user_agent(USER_AGENT)
        // The well-known file is served by the host itself; a redirect off it
        // would not prove ownership, so cap redirects tightly.
        .redirect(reqwest::redirect::Policy::limited(2))
        .build()
        .map_err(unread)
}

/// GET `https://{host}/.well-known/rever-verify.txt` and return its body.
fn well_known_get(host: &str) -> Result<String, Failure> {
    let url = well_known_url(host).ok_or(("scan.trust.noHost", String::new()))?;
    let response = client()?.get(&url).send().map_err(unread)?;
    if !response.status().is_success() {
        return Err((
            "scan.trust.fileStatus",
            response.status().as_u16().to_string(),
        ));
    }
    let bytes = response.bytes().map_err(unread)?;
    let end = bytes.len().min(MAX_BODY);
    Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

/// Resolve the TXT records of `host` over DoH and return their values.
fn doh_txt(host: &str) -> Result<Vec<String>, Failure> {
    let name = dns_name(host).ok_or(("scan.trust.noHost", String::new()))?;
    let response = client()?
        .get(DOH_ENDPOINT)
        .query(&[("name", name.as_str()), ("type", "TXT")])
        .header("Accept", "application/dns-json")
        .send()
        .map_err(unread)?;
    if !response.status().is_success() {
        return Err((
            "scan.trust.dnsStatus",
            response.status().as_u16().to_string(),
        ));
    }
    Ok(parse_doh_txt(&response.text().map_err(unread)?))
}

/// The hostname to resolve, without a port (DNS has no port).
fn dns_name(host: &str) -> Option<String> {
    let key = rever_scope::owned::owned_key(host)?;
    Some(key.split(':').next().unwrap_or(&key).to_owned())
}

/// Pull the TXT record values out of a DoH JSON response (`Answer[].data`),
/// stripping the surrounding quotes a TXT record is returned with. Pure, so the
/// parsing is tested without a network.
pub fn parse_doh_txt(json: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    value
        .get("Answer")
        .and_then(|a| a.as_array())
        .map(|answers| {
            answers
                .iter()
                .filter_map(|answer| answer.get("data").and_then(|d| d.as_str()))
                .map(unquote_txt)
                .collect()
        })
        .unwrap_or_default()
}

/// A DoH TXT `data` value is JSON-stringified with surrounding quotes; a long
/// record is split into several quoted chunks. Join the chunks and drop quotes.
fn unquote_txt(data: &str) -> String {
    let trimmed = data.trim();
    if !trimmed.contains('"') {
        return trimmed.to_owned();
    }
    let mut out = String::new();
    let mut in_quote = false;
    let mut escaped = false;
    for ch in trimmed.chars() {
        match ch {
            '\\' if in_quote && !escaped => escaped = true,
            '"' if !escaped => in_quote = !in_quote,
            _ if in_quote => {
                out.push(ch);
                escaped = false;
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_doh_txt_reads_answer_data_and_strips_quotes() {
        let json = r#"{"Status":0,"Answer":[
            {"name":"staging.example.com.","type":16,"data":"\"rever-verify=deadbeef\""},
            {"name":"staging.example.com.","type":16,"data":"\"v=spf1 -all\""}
        ]}"#;
        let records = parse_doh_txt(json);
        assert_eq!(records, ["rever-verify=deadbeef", "v=spf1 -all"]);
        assert!(txt_proves_token(&records, "deadbeef"));
    }

    #[test]
    fn parse_doh_txt_joins_a_split_record() {
        // A TXT record over 255 bytes is returned as several quoted chunks.
        let json = r#"{"Answer":[{"type":16,"data":"\"rever-\" \"verify=cafef00d\""}]}"#;
        assert_eq!(parse_doh_txt(json), ["rever-verify=cafef00d"]);
    }

    #[test]
    fn parse_doh_txt_is_empty_for_no_answer_or_garbage() {
        assert!(parse_doh_txt(r#"{"Status":3}"#).is_empty());
        assert!(parse_doh_txt("not json").is_empty());
        assert!(parse_doh_txt(r#"{"Answer":[]}"#).is_empty());
    }

    #[test]
    fn dns_name_drops_the_port() {
        assert_eq!(
            dns_name("staging.example.com:8443").as_deref(),
            Some("staging.example.com")
        );
        assert_eq!(
            dns_name("https://staging.example.com/x").as_deref(),
            Some("staging.example.com")
        );
        assert_eq!(dns_name("  "), None);
    }
}
