//! `cache_poison_probe` — web cache poisoning via unkeyed inputs. Two stages:
//!
//! 1. Offline: read the captured response and detect whether it is cacheable
//!    (`Cache-Control: public` / `s-maxage`, an `Age` header, an `X-Cache` /
//!    `CF-Cache-Status` HIT, a `Via` or CDN header) and whether a request header
//!    that is likely UNKEYED (`X-Forwarded-Host`, `X-Forwarded-Scheme`,
//!    `X-Forwarded-Proto`, `X-Host`, `X-Original-URL`, `X-Rewrite-URL`) was
//!    reflected into the response body or `Location`. A cacheable response that
//!    reflects an unkeyed header is a candidate (medium).
//! 2. Active (gated to loopback / lab hosts, like `host_header_probe`): send the
//!    request with one unkeyed header set to an attacker marker plus a
//!    cache-buster query, and check that the response reflects the marker AND is
//!    cacheable. Then send a SECOND clean request with the same cache key (same
//!    cache-buster, no unkeyed header): if it serves the marker, a shared cache
//!    stored the poisoned response for a clean request — poisoning confirmed
//!    (high), `vulnerable: true`. Two requests, no sweeping.
//!
//! Grounded in the public web-cache-poisoning literature (PortSwigger unkeyed
//! `X-Forwarded-Host`), not invented payloads. Checklist adapted from
//! Claude-BugHunter (CC-BY-4.0), github.com/elementalsouls/Claude-BugHunter.

use std::sync::PoisonError;
use std::time::Duration;

use rever_scope::fence::{is_lab_host, is_loopback_host};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{RequestSpec, build_request_spec, build_spec_ignoring_body, send};
use serde_json::{Value, json};
use url::Url;

use crate::args::{text, validate};
use crate::common::random_nonce;
use crate::{pretty, schema};

const SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// The request headers a shared cache commonly leaves OUT of the cache key, so a
/// value a back end trusts from one of them is served to every later visitor.
const UNKEYED_HEADERS: [&str; 6] = [
    "X-Forwarded-Host",
    "X-Forwarded-Scheme",
    "X-Forwarded-Proto",
    "X-Host",
    "X-Original-URL",
    "X-Rewrite-URL",
];

/// Why the captured response looks cacheable by a shared cache. Any one signal
/// is enough to treat the endpoint as a cache-poisoning candidate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CacheSignals {
    /// `Cache-Control` carries `public` or `s-maxage` and no `no-store`.
    cache_control: bool,
    /// An `Age` header (the response came from, or sat in, a shared cache).
    age: bool,
    /// `X-Cache` / `CF-Cache-Status` reported a HIT.
    hit: bool,
    /// A `Via` or a CDN marker header (served through a shared cache).
    via_cdn: bool,
}

impl CacheSignals {
    fn cacheable(&self) -> bool {
        self.cache_control || self.age || self.hit || self.via_cdn
    }
}

/// Case-insensitive header lookup over a captured header list.
fn header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Classify the response's cache headers. A `no-store` disqualifies the
/// `Cache-Control` signal, since a shared cache must not store the response.
fn cache_signals(headers: &[(String, String)]) -> CacheSignals {
    let cc = header_ci(headers, "cache-control")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let cache_control =
        (cc.contains("public") || cc.contains("s-maxage")) && !cc.contains("no-store");
    let age = header_ci(headers, "age").is_some();
    let hit = ["x-cache", "cf-cache-status"].iter().any(|name| {
        header_ci(headers, name).is_some_and(|value| value.to_ascii_lowercase().contains("hit"))
    });
    let via_cdn = ["via", "cf-ray", "x-served-by", "x-cdn", "x-amz-cf-id"]
        .iter()
        .any(|name| header_ci(headers, name).is_some());
    CacheSignals {
        cache_control,
        age,
        hit,
        via_cdn,
    }
}

/// The `Location` header value, for reflection checks.
fn location_of(headers: &[(String, String)]) -> Option<&str> {
    header_ci(headers, "location")
}

/// The unkeyed request headers whose value is reflected into the response body
/// or `Location`. These are the inputs that can poison the cache. Empty values
/// are skipped (a bare `X-Forwarded-Proto: https` echo is not a marker).
fn reflected_unkeyed(
    request_headers: &[(String, String)],
    body: &str,
    location: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    for name in UNKEYED_HEADERS {
        let Some(value) = header_ci(request_headers, name) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        if reflects(value, body, location) && !out.iter().any(|kept| kept == name) {
            out.push(name.to_owned());
        }
    }
    out
}

/// Whether `marker` appears in the body or the `Location` header.
fn reflects(marker: &str, body: &str, location: Option<&str>) -> bool {
    if marker.is_empty() {
        return false;
    }
    body.contains(marker) || location.is_some_and(|value| value.contains(marker))
}

/// The attach matcher: the scan wires `cache_poison_probe` only to GET responses
/// that are cacheable by a shared cache, or that already reflect an unkeyed
/// header. Pure, so the scan can call it over a captured request offline.
pub fn is_cache_poison_candidate(
    method: &str,
    response_headers: &[(String, String)],
    request_headers: &[(String, String)],
    response_body: &str,
) -> bool {
    if !method.eq_ignore_ascii_case("GET") {
        return false;
    }
    cache_signals(response_headers).cacheable()
        || !reflected_unkeyed(
            request_headers,
            response_body,
            location_of(response_headers),
        )
        .is_empty()
}

/// The header the active stage probes: the one reflected offline, else the first
/// unkeyed header the request already carried, else `X-Forwarded-Host`.
fn header_to_probe(offline_reflected: &[String], request_headers: &[(String, String)]) -> String {
    if let Some(first) = offline_reflected.first() {
        return first.clone();
    }
    for name in UNKEYED_HEADERS {
        if header_ci(request_headers, name).is_some() {
            return name.to_owned();
        }
    }
    "X-Forwarded-Host".to_owned()
}

/// One deduplicated finding, keyed by `(endpoint, header)`; the endpoint is fixed
/// per call, so the header alone is the dedupe key.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Finding {
    header: String,
    severity: &'static str,
    confirmed: bool,
    note: String,
}

/// What one active send observed.
#[derive(Clone, Debug, Default)]
struct ActiveSend {
    attempted: bool,
    sent: bool,
    status: u16,
    reflected: bool,
    cacheable: bool,
    note: String,
}

/// Build the deduplicated findings from the offline view and the active pair.
/// A confirmed poisoning (the clean request served the marker) is high and sets
/// `vulnerable`; a cacheable response that reflects an unkeyed header is a
/// medium candidate. The reflection is read from the capture or from the active
/// poison response.
fn findings_of(
    header: &str,
    offline_reflected: &[String],
    offline_cacheable: bool,
    poison: &ActiveSend,
    clean_reflected: bool,
) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    let confirmed = poison.sent && poison.reflected && poison.cacheable && clean_reflected;
    // The same precondition the offline stage reads from the capture as seen by
    // the active pair with its own marker.
    let active_reflected = poison.sent && poison.reflected && poison.cacheable;
    let note = if confirmed {
        format!(
            "A request carrying an attacker value in {header} was sent and the clean request with the same cache key got that value back. The shared cache serves the poisoned response to every visitor (web cache poisoning confirmed)."
        )
    } else if offline_cacheable && active_reflected {
        format!(
            "A cacheable response reflected the attacker marker sent in the unkeyed header {header}. The clean request with the same cache key did not receive it. The precondition for cache poisoning is met and the poisoning itself is not proven. Confirm it with a shared cache in front of the endpoint."
        )
    } else if offline_cacheable && offline_reflected.iter().any(|name| name == header) {
        format!(
            "A cacheable response reflects the value of the unkeyed header {header} in its body or Location. A shared cache that keys this request together with a clean one makes it a cache poisoning candidate. The active check verifies whether the clean request receives the poisoned response."
        )
    } else {
        return out;
    };
    out.push(Finding {
        header: header.to_owned(),
        severity: if confirmed { "high" } else { "medium" },
        confirmed,
        note,
    });
    out
}

/// Set one request header, replacing any existing value case-insensitively.
fn set_header(spec: &mut RequestSpec, name: &str, value: &str) {
    spec.headers
        .retain(|key, _| !key.eq_ignore_ascii_case(name));
    spec.headers.insert(name.to_owned(), value.to_owned());
}

/// Remove one request header, whatever its case.
fn remove_header(spec: &mut RequestSpec, name: &str) {
    spec.headers
        .retain(|key, _| !key.eq_ignore_ascii_case(name));
}

/// Append `key=value` to the URL's query so both active requests share one fresh
/// cache key no earlier traffic could have populated.
fn with_cache_buster(url: &str, key: &str, value: &str) -> String {
    match Url::parse(url) {
        Ok(mut parsed) => {
            parsed.query_pairs_mut().append_pair(key, value);
            parsed.to_string()
        }
        Err(_) => url.to_owned(),
    }
}

pub struct CachePoisonProbe;

impl Tool for CachePoisonProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "cache_poison_probe",
            "Confirm web cache poisoning via an unkeyed request header at a cacheable GET endpoint. OFFLINE it reads the captured response and reports whether it is cacheable by a shared cache (Cache-Control public/s-maxage, an Age header, an X-Cache/CF-Cache-Status HIT, a Via/CDN header) and whether an unkeyed request header (X-Forwarded-Host, X-Forwarded-Scheme, X-Forwarded-Proto, X-Host, X-Original-URL, X-Rewrite-URL) is reflected into the body or Location: a cacheable response that reflects one is a medium candidate. ACTIVE (gated to loopback / lab hosts) it sends the request with one unkeyed header set to an attacker marker plus a cache-buster query, checks the response reflects the marker and is cacheable, then sends a SECOND clean request with the same cache key: if that clean request serves the marker, a shared cache stored the poisoned response (high, vulnerable:true). When the endpoint is cacheable and the marker is reflected but the clean request does not serve it the result is that medium candidate and not a confirmed one. Two requests only, no sweeping. Dedupes by (endpoint, header) and returns a top-level `vulnerable` boolean. Checklist adapted from Claude-BugHunter (CC-BY-4.0).",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured GET request whose response is cacheable or already reflects an unkeyed header (X-Forwarded-Host etc.)" },
                    "active": { "type": "boolean", "description": "Also send the poison + clean request pair over the fence (loopback / lab only); default true" }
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
            let want_active = args.get("active").and_then(Value::as_bool).unwrap_or(true);

            // One lock: build the base spec and read the captured response.
            let (base, response_headers, response_body) = {
                let store = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                let base = if want_active {
                    build_request_spec(&store, Some(&request_id), None)
                } else {
                    build_spec_ignoring_body(&store, &request_id)
                };
                let base = match base {
                    Ok(spec) => spec,
                    Err(error) => return err(error),
                };
                let stored = store.get(&request_id);
                let response_headers = stored
                    .and_then(|stored| stored.response_headers.clone())
                    .unwrap_or_default();
                let response_body = stored
                    .and_then(|stored| stored.response_body.clone())
                    .unwrap_or_default();
                (base, response_headers, response_body)
            };

            let response_pairs: Vec<(String, String)> = response_headers
                .iter()
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect();
            let request_pairs: Vec<(String, String)> = base
                .headers
                .iter()
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect();

            let signals = cache_signals(&response_pairs);
            let offline_reflected =
                reflected_unkeyed(&request_pairs, &response_body, location_of(&response_pairs));
            let header = header_to_probe(&offline_reflected, &request_pairs);

            let mut poison = ActiveSend::default();
            let mut clean_reflected = false;
            let mut clean = ActiveSend::default();
            if want_active {
                if is_loopback_host(&base.url) || is_lab_host(&base.url) {
                    let marker = format!("evil-{}.example", random_nonce());
                    let buster = random_nonce();
                    let url = with_cache_buster(&base.url, "cpb", &buster);

                    // Poison: the unkeyed header carries the attacker marker.
                    let mut poison_spec = base.clone();
                    poison_spec.url = url.clone();
                    set_header(&mut poison_spec, &header, &marker);
                    let p = send(&poison_spec, SEND_TIMEOUT).await;
                    let p_sent = p.status != 204 && p.answered();
                    let p_cacheable = cache_signals(&p.headers).cacheable();
                    let p_reflected = reflects(&marker, &p.body, p.header("location"));
                    poison = ActiveSend {
                        attempted: true,
                        sent: p_sent,
                        status: p.status,
                        reflected: p_reflected,
                        cacheable: p_cacheable,
                        note: p.error.clone().unwrap_or_else(|| {
                            "sent one poison request with the unkeyed header".to_owned()
                        }),
                    };

                    // Clean: same cache key, no unkeyed header. If it serves the
                    // marker, the cache stored the poisoned response.
                    if p_sent {
                        let mut clean_spec = base.clone();
                        clean_spec.url = url;
                        remove_header(&mut clean_spec, &header);
                        let c = send(&clean_spec, SEND_TIMEOUT).await;
                        let c_sent = c.status != 204 && c.answered();
                        clean_reflected =
                            c_sent && reflects(&marker, &c.body, c.header("location"));
                        clean = ActiveSend {
                            attempted: true,
                            sent: c_sent,
                            status: c.status,
                            reflected: clean_reflected,
                            cacheable: cache_signals(&c.headers).cacheable(),
                            note: c.error.unwrap_or_else(|| {
                                "sent one clean request with the same cache key".to_owned()
                            }),
                        };
                    }
                } else {
                    let host = Url::parse(&base.url)
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_owned))
                        .unwrap_or_default();
                    poison.note = format!(
                        "The active stage is limited to loopback / lab hosts. {host} is neither so only the offline analysis ran. Mark a host you own as a lab target to run it."
                    );
                }
            }

            let findings = findings_of(
                &header,
                &offline_reflected,
                signals.cacheable(),
                &poison,
                clean_reflected,
            );
            let vulnerable = findings.iter().any(|finding| finding.confirmed);

            ok(pretty(&json!({
                "vulnerable": vulnerable,
                "findingsCount": findings.len(),
                "headerProbed": header,
                "offline": {
                    "cacheable": signals.cacheable(),
                    "cacheControl": signals.cache_control,
                    "age": signals.age,
                    "cacheHit": signals.hit,
                    "viaOrCdn": signals.via_cdn,
                    "reflectedUnkeyedHeaders": offline_reflected,
                },
                "active": {
                    "attempted": poison.attempted,
                    "poison": {
                        "sent": poison.sent,
                        "status": poison.status,
                        "reflected": poison.reflected,
                        "cacheable": poison.cacheable,
                        "note": poison.note,
                    },
                    "clean": {
                        "sent": clean.sent,
                        "status": clean.status,
                        "servedPoisoned": clean.reflected,
                        "note": clean.note,
                    },
                },
                "findings": findings
                    .iter()
                    .map(|finding| json!({
                        "header": finding.header,
                        "severity": finding.severity,
                        "status": if finding.confirmed { "validated" } else { "candidate" },
                        "note": finding.note,
                    }))
                    .collect::<Vec<_>>(),
                "note": if vulnerable {
                    "A confirmed poisoning means a clean request served the attacker marker from a shared cache."
                } else if findings.is_empty() {
                    "No cache poisoning found. The endpoint is not cacheable, reflects no unkeyed header, or the active pair did not confirm."
                } else {
                    "A candidate: the response is cacheable and reflects an unkeyed header, but the clean request did not serve the marker. It is a candidate, not confirmed."
                },
            })))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn cache_signals_detect_each_shared_cache_indicator() {
        assert!(cache_signals(&pairs(&[("Cache-Control", "public, max-age=60")])).cache_control);
        assert!(cache_signals(&pairs(&[("Cache-Control", "s-maxage=600")])).cache_control);
        assert!(cache_signals(&pairs(&[("Age", "12")])).age);
        assert!(cache_signals(&pairs(&[("X-Cache", "HIT")])).hit);
        assert!(cache_signals(&pairs(&[("CF-Cache-Status", "hit")])).hit);
        assert!(cache_signals(&pairs(&[("Via", "1.1 varnish")])).via_cdn);
        assert!(cache_signals(&pairs(&[("CF-Ray", "abc")])).via_cdn);
    }

    #[test]
    fn cache_signals_no_store_cancels_the_cache_control_signal() {
        let signals = cache_signals(&pairs(&[("Cache-Control", "public, no-store")]));
        assert!(!signals.cache_control);
        assert!(!signals.cacheable());
    }

    #[test]
    fn cache_signals_private_only_is_not_cacheable() {
        assert!(!cache_signals(&pairs(&[("Cache-Control", "private, max-age=0")])).cacheable());
    }

    #[test]
    fn x_cache_miss_is_not_a_hit() {
        assert!(!cache_signals(&pairs(&[("X-Cache", "MISS")])).hit);
    }

    #[test]
    fn reflected_unkeyed_finds_the_header_whose_value_is_in_the_body() {
        let request = pairs(&[("X-Forwarded-Host", "evil.example")]);
        let body = r#"<link href="https://evil.example/app.css">"#;
        assert_eq!(
            reflected_unkeyed(&request, body, None),
            vec!["X-Forwarded-Host".to_owned()]
        );
    }

    #[test]
    fn reflected_unkeyed_finds_the_header_whose_value_is_in_location() {
        let request = pairs(&[("X-Forwarded-Host", "evil.example")]);
        assert_eq!(
            reflected_unkeyed(&request, "", Some("https://evil.example/login")),
            vec!["X-Forwarded-Host".to_owned()]
        );
    }

    #[test]
    fn reflected_unkeyed_ignores_headers_not_echoed_and_empty_values() {
        // Present but not reflected anywhere.
        assert!(
            reflected_unkeyed(
                &pairs(&[("X-Forwarded-Host", "evil.example")]),
                "home",
                None
            )
            .is_empty()
        );
        // Present but empty: not a marker.
        assert!(reflected_unkeyed(&pairs(&[("X-Host", "")]), "", None).is_empty());
        // A keyed header that happens to be reflected is not an unkeyed input.
        assert!(reflected_unkeyed(&pairs(&[("User-Agent", "evil")]), "evil", None).is_empty());
    }

    #[test]
    fn candidate_requires_get_and_a_cacheable_or_reflecting_response() {
        let cacheable = pairs(&[("Cache-Control", "public, max-age=60")]);
        assert!(is_cache_poison_candidate("GET", &cacheable, &[], ""));
        // A non-GET method never attaches.
        assert!(!is_cache_poison_candidate("POST", &cacheable, &[], ""));
        // GET but not cacheable and no reflection: no attach.
        assert!(!is_cache_poison_candidate(
            "GET",
            &pairs(&[("Cache-Control", "private")]),
            &[],
            ""
        ));
        // GET, not cacheable, but reflects an unkeyed header: attach.
        assert!(is_cache_poison_candidate(
            "GET",
            &[],
            &pairs(&[("X-Forwarded-Host", "evil.example")]),
            "https://evil.example/x"
        ));
    }

    #[test]
    fn header_to_probe_prefers_reflected_then_present_then_default() {
        assert_eq!(
            header_to_probe(&["X-Host".to_owned()], &pairs(&[("X-Forwarded-Host", "a")])),
            "X-Host"
        );
        assert_eq!(
            header_to_probe(&[], &pairs(&[("X-Original-URL", "/a")])),
            "X-Original-URL"
        );
        assert_eq!(header_to_probe(&[], &[]), "X-Forwarded-Host");
    }

    #[test]
    fn with_cache_buster_appends_a_query_pair() {
        assert_eq!(
            with_cache_buster("https://a.test/p", "cpb", "z1"),
            "https://a.test/p?cpb=z1"
        );
        assert_eq!(
            with_cache_buster("https://a.test/p?x=1", "cpb", "z1"),
            "https://a.test/p?x=1&cpb=z1"
        );
    }

    #[test]
    fn findings_confirmed_poison_is_high_and_vulnerable() {
        let poison = ActiveSend {
            attempted: true,
            sent: true,
            reflected: true,
            cacheable: true,
            ..ActiveSend::default()
        };
        let findings = findings_of(
            "X-Forwarded-Host",
            &["X-Forwarded-Host".to_owned()],
            true,
            &poison,
            true,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, "high");
        assert!(findings[0].confirmed);
    }

    #[test]
    fn findings_offline_cacheable_reflection_is_a_medium_candidate() {
        // No active confirmation, but the offline view is cacheable and reflects.
        let findings = findings_of(
            "X-Forwarded-Host",
            &["X-Forwarded-Host".to_owned()],
            true,
            &ActiveSend::default(),
            false,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, "medium");
        assert!(!findings[0].confirmed);
    }

    #[test]
    fn findings_active_reflection_on_a_cacheable_endpoint_is_a_medium_candidate() {
        // The captured response is cacheable and the poison request's marker came
        // back in a cacheable response. The clean request did not serve it: the
        // precondition is met and the poisoning itself is not proven.
        let poison = ActiveSend {
            attempted: true,
            sent: true,
            reflected: true,
            cacheable: true,
            ..ActiveSend::default()
        };
        let findings = findings_of("X-Forwarded-Host", &[], true, &poison, false);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, "medium");
        assert!(!findings[0].confirmed);
    }

    #[test]
    fn findings_empty_when_poison_reflected_but_clean_request_did_not() {
        // The back end reflected the marker, but the cache did not serve it to the
        // clean request: not poisoning, and nothing was cacheable/reflected offline.
        let poison = ActiveSend {
            attempted: true,
            sent: true,
            reflected: true,
            cacheable: true,
            ..ActiveSend::default()
        };
        assert!(findings_of("X-Forwarded-Host", &[], false, &poison, false).is_empty());
    }

    #[test]
    fn findings_dedup_by_header_keeps_one_row() {
        // One header probed → at most one finding row for it.
        let poison = ActiveSend {
            attempted: true,
            sent: true,
            reflected: true,
            cacheable: true,
            ..ActiveSend::default()
        };
        let findings = findings_of(
            "X-Forwarded-Host",
            &["X-Forwarded-Host".to_owned()],
            true,
            &poison,
            true,
        );
        assert_eq!(findings.len(), 1, "one header, one row");
    }
}
