//! Pure finding-dedup helpers.
//!
//! Twenty parallel scan workers each record the same public endpoint; without
//! a key the export report repeats one endpoint once per tab that saw it.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::findings_scope::{canonical_origin_key, origin_of};
use crate::js_regex;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DedupableFinding {
    pub id: String,
    pub title: String,
    pub body: String,
    pub category: String,
    pub severity: String,
    pub status: String,
    pub tags: Vec<String>,
    pub evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Epoch milliseconds.
    pub created_at: i64,
    /// Every other field of the stored finding. The TypeScript is generic over
    /// `T extends DedupableFinding` and a merge keeps the primary's fields with
    /// `...primary`; carrying them here does the same without a trait.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeResult {
    pub merged: Vec<DedupableFinding>,
    pub merged_away: usize,
}

fn severity_rank(severity: &str) -> Option<u8> {
    Some(match severity {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => return None,
    })
}

/// A pure-negative result ("I checked X and it's fine / not a vuln") is scan
/// noise, not a deliverable — a weak worker floods the report with "static CSS
/// served without auth = expected" notes instead of the one real vuln. Workers
/// label these themselves: `false_positive` status, or a `negative` tag. Enforce
/// deterministically so prose ("don't record negatives") a model can ignore
/// becomes a rule it can't. The report carries only confirmed/candidate vulns.
pub fn is_scan_noise<S: AsRef<str>>(status: &str, tags: &[S]) -> bool {
    status == "false_positive" || tags.iter().any(|t| t.as_ref().to_lowercase() == "negative")
}

/// Canonicalise a path for keying: collapse duplicate slashes and strip the
/// trailing one. The `//get_ticket` vs `/get_ticket` of an ACL-bypass write-up is
/// the SAME endpoint for dedup (the raw form stays in the body); without this the
/// bypass's own double-slash scatters the key across restatements.
fn canon_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        if c != '/' || !out.ends_with('/') {
            out.push(c);
        }
    }
    out.truncate(out.trim_end_matches('/').len());
    if out.is_empty() {
        out.push('/');
    }
    out
}

static URL_RE: LazyLock<Regex> = LazyLock::new(|| js_regex(r#"(?i-u:https?)://[^\s`)\]"'<>]+"#));
static BARE_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| js_regex(r#"(?:^|[\s(`"'])(/[A-Za-z0-9\-_./]{2,})"#));
static DOMAIN_RE: LazyLock<Regex> =
    LazyLock::new(|| js_regex(r"\b([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\b"));

/// host(:port)+path of the first URL in the text, or first bare-path form.
fn host_path_of(text: &str) -> Option<String> {
    if let Some(found) = URL_RE.find(text) {
        let u = Url::parse(found.as_str()).ok()?;
        let host = u.host_str().unwrap_or("").to_lowercase();
        let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
        // The url crate leaves '^' raw in a path; `new URL()` percent-encodes it.
        let path = u.path().replace('^', "%5E");
        return Some(format!("{host}{port}{}", canon_path(&path)));
    }
    // No absolute URL: workers write titles like "site.com — public API (/api/x)".
    // Combine the first domain-like token with the first bare path so that form
    // still lands on the same key as the full-URL form.
    let path = canon_path(BARE_PATH_RE.captures(text)?.get(1)?.as_str());
    Some(match DOMAIN_RE.captures(text).and_then(|c| c.get(1)) {
        Some(domain) => format!("{}{path}", domain.as_str().to_lowercase()),
        None => path,
    })
}

/// `key` of `f`, which names the `place` ([`host_path_of`]), with the site `f` was filed
/// under: the entries of two sites never share a key, also when both name a path alone or
/// the same foreign address. A place on that site says it already.
fn of_site(f: &DedupableFinding, place: &str, key: String) -> String {
    let filed = f.extra.get("origin").and_then(serde_json::Value::as_str);
    let host = place.split('/').next().unwrap_or_default();
    let named = origin_of(Some(&format!("https://{host}")));
    match canonical_origin_key(filed) {
        Some(site) if named.as_ref() != Some(&site) => format!("{key}|{site}"),
        _ => key,
    }
}

/// Identity of an endpoint finding: host + path of the first URL in the
/// title/body (query stripped), or the first bare absolute path when no URL
/// appears. None = no key (never deduped) — only 'endpoint' inventory entries
/// are keyed here; vuln findings get their own class-scoped key below.
pub fn endpoint_key_of(f: &DedupableFinding) -> Option<String> {
    if f.category != "endpoint" {
        return None;
    }
    let place = host_path_of(&format!("{}\n{}", f.title, f.body))?;
    Some(of_site(f, &place, place.clone()))
}

// Class of a vuln claim, matched on title + tags. Order matters: specific
// classes before generic ones ("Header Injection" is crlf, not headers).
//
// The TypeScript patterns carry /i; here the text is ASCII-lowercased first and
// the patterns are case-sensitive, which is the same folding JavaScript applies
// without the u flag (no "K" KELVIN SIGN matching "k").
static VULN_CLASS_PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    [
        ("cmdi", r"command.?inject|\bcmdi\b|\brce\b"),
        ("ssti", r"template.?inject|\bssti\b"),
        ("sqli", r"sql.?inject|\bsqli\b"),
        ("ssrf", r"\bssrf\b|server.?side.?request"),
        ("lfi", r"\blfi\b|path.?traversal|local.?file.?incl"),
        ("idor", r"\bidor\b|\bbola\b|broken.?object"),
        ("crlf", r"\bcrlf\b|header.?inject"),
        ("redirect", r"open.?redirect"),
        ("pathwrite", r"arbitrary.?file.?write|path.?travers|file.?write"),
        (
            "headers",
            r"security[\s\w-]{0,20}?headers?\b|missing[^\n]*headers?\b|response[\s-]?header|header[\s-]?posture|\bcsp\b|content.?security|hsts|x.?frame|nosniff|clickjack",
        ),
        ("cors", r"\bcors\b|wildcard.?origin|access.?control.?allow.?origin|\bacao\b"),
        (
            "csrf",
            r"\bcsrf\b|cross.?site.?request.?forgery|state.?chang|content.?injection|content.?spoof",
        ),
        ("xss", r"\bxss\b|cross.?site.?script"),
        (
            "accesscontrol",
            r"\bacl\b|access.?control|path.?normaliz|path.?confus|proxy.?(deny|bypass)|haproxy|deny.?rule",
        ),
        ("jwt", r"\bjwt\b|token.?forge|\bjws\b|alg.?confusion|python_jwt|jwcrypto"),
        ("auth", r"broken.?auth|auth.?bypass|unauth"),
        ("secret", r"\bsecret\b|api.?key|credential|token.?leak"),
        (
            "session",
            r"after.{0,10}log.?out|log.?out 후에|로그아웃.?(?:후|뒤|해도|이후)|session.?(?:invalidation|revocation)",
        ),
    ]
    .into_iter()
    // JavaScript's `.` also refuses \r, U+2028 and U+2029, not only \n, and it
    // matches one UTF-16 unit — so a lone `.?` never spans an astral character
    // (an emoji between two words is two units there).
    .map(|(class, pattern)| {
        let any = r"[^\n\r\u{2028}\u{2029}\u{10000}-\u{10FFFF}]?";
        (class, js_regex(&pattern.replace(".?", any)))
    })
    .collect()
});

/// The title without the parameter a machine check names in it (`Machine probe fired: xss in
/// csp (GET /a)`). The site picks that name, and `csp` or `csrf_token` is no weakness.
pub fn title_without_param(f: &DedupableFinding) -> Cow<'_, str> {
    let check = f.extra.get("machineCheck").and_then(|check| check.as_str());
    let shorter = check.and_then(|check| {
        let title = f.title.strip_prefix("Machine probe ")?;
        let (state, rest) = title.split_once(&format!(": {check} in "))?;
        let (_, endpoint) = rest.rsplit_once(" (")?;
        Some(format!("Machine probe {state}: {check} ({endpoint}"))
    });
    shorter.map_or(Cow::Borrowed(&f.title), Cow::Owned)
}

fn vuln_class_of(f: &DedupableFinding) -> Option<&'static str> {
    let text = format!("{} {}", title_without_param(f), f.tags.join(" ")).to_ascii_lowercase();
    VULN_CLASS_PATTERNS
        .iter()
        .find(|(_, re)| re.is_match(&text))
        .map(|(class, _)| *class)
}

/// Whether a finding is about a token itself (how it is signed, how long it lives, what it
/// carries): it has the `jwt` tag of the checklist and names no other weakness. The token
/// that reads another user's order is an access finding.
pub fn is_token_claim(f: &DedupableFinding) -> bool {
    let tagged = |start: &str| {
        f.tags
            .iter()
            .any(|tag| tag.to_ascii_lowercase().starts_with(start))
    };
    let text = format!("{} {}", f.title, f.tags.join(" ")).to_ascii_lowercase();
    f.category != "endpoint"
        && f.severity != "info"
        && tagged("jwt")
        && !tagged("broken_auth")
        && VULN_CLASS_PATTERNS
            .iter()
            .all(|(class, re)| ["jwt", "auth", "secret"].contains(class) || !re.is_match(&text))
}

static VULN_PARAM_PATTERNS: LazyLock<[Regex; 3]> = LazyLock::new(|| {
    [
        js_regex(r#"[`'"](\w{2,})[`'"]\s*\b(?i-u:param(?:eter)?)\b"#),
        js_regex(r"[?&](\w+)="),
        js_regex(r#"\b(?i-u:param(?:eter)?)\s*[:=]\s*"?(\w+)"?"#),
    ]
});

// The injection site: backticked word before "param(parameter)", ?param= in the
// title, or param:"x" style. '' when not stated — same class+endpoint with no
// param stated merges (the claim is the same sink).
fn vuln_param_of(title: &str) -> &str {
    VULN_PARAM_PATTERNS
        .iter()
        .find_map(|re| re.captures(title).and_then(|c| c.get(1)))
        .map_or("", |m| m.as_str())
}

const HOST_WIDE_CLASSES: [&str; 2] = ["headers", "cors"];

/// Identity of a vuln finding: vulnerability class + endpoint + param. N probe
/// workers each validate the same sink (e.g. reflected XSS on ?format=) and
/// report it with different titles — class|endpoint|param is the shared claim.
/// Covers 'vuln' and 'other' (misconfig/headers/CSRF land in 'other' and dupe
/// just as often). None = never deduped: unknown class, or auth/secret/endpoint
/// categories whose same-endpoint findings stay separate claims.
pub fn vuln_key_of(f: &DedupableFinding) -> Option<String> {
    if f.category != "vuln" && f.category != "other" {
        return None;
    }
    let class = vuln_class_of(f)?;
    let ep = host_path_of(&format!("{}\n{}", f.title, f.body))?;
    // Host-wide issues (no security headers, wildcard CORS) are a property of the
    // server, not one route — workers report them once per endpoint they touch.
    // Key by host alone so N endpoints collapse to one (merge keeps max severity,
    // so a real CORS-on-login medium isn't lost in an asset-CORS low).
    if HOST_WIDE_CLASSES.contains(&class) {
        let host = ep
            .split('/')
            .next()
            .filter(|h| !h.is_empty())
            .unwrap_or(&ep);
        return Some(of_site(f, &ep, format!("vulnlike|{class}|{host}")));
    }
    let param = vuln_param_of(&f.title);
    let key = format!("vulnlike|{class}|{ep}|{param}");
    Some(of_site(f, &ep, key))
}

fn dedup_key_of(f: &DedupableFinding) -> Option<String> {
    endpoint_key_of(f).or_else(|| vuln_key_of(f))
}

/// An empty request id counts as absent, as it does in the TypeScript truthiness check.
fn request_id_of(f: &DedupableFinding) -> Option<&String> {
    f.request_id.as_ref().filter(|id| !id.is_empty())
}

/// Insertion-ordered union, like spreading into a `Set`.
fn union<'a>(items: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        if !out.contains(item) {
            out.push(item.clone());
        }
    }
    out
}

// JavaScript's `.length`: bodies mix Hangul and ASCII, and comparing UTF-8 byte
// lengths would pick a different primary than the Electron app did.
fn js_length(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Whether somebody proved the weakness of `f`. A note proves none.
fn proven(f: &DedupableFinding) -> bool {
    matches!(f.status.as_str(), "validated" | "confirmed") && f.severity != "info"
}

/// How much the last "Check again" of `f` leaves standing. A finding that nobody checked
/// again stands as the scan found it, which is more than one that was not found any more.
fn left_standing(f: &DedupableFinding) -> u8 {
    let Some(checked) = f.extra.get("checkedAgain") else {
        return 1;
    };
    match checked["result"].as_str() {
        Some("stillThere") => 4,
        Some("sameSign") => 3,
        Some("notFound") => 0,
        // It could not be checked.
        _ => 2,
    }
}

/// Merge findings that share a key (endpoint inventory: host+path; vuln claims:
/// class+endpoint+param): the longest body becomes the primary, evidence/tags union, the
/// severity is the one of the proven side and else the highest, earliest createdAt keeps.
/// What the other one of a weakness says stands under it: two that were taken for one stay
/// two texts. Everything else passes through untouched. Order is preserved (first
/// occurrence position).
fn absorb_finding(prev: DedupableFinding, f: DedupableFinding) -> DedupableFinding {
    let (mut primary, absorbed) = if js_length(&f.body) > js_length(&prev.body) {
        (f, prev)
    } else {
        (prev, f)
    };
    let primary_outranks = match (proven(&primary), proven(&absorbed)) {
        (true, false) => true,
        (false, true) => false,
        // An unknown severity on either side falls to the absorbed one, as the
        // `undefined >= n` comparison does.
        _ => matches!(
            (severity_rank(&primary.severity), severity_rank(&absorbed.severity)),
            (Some(p), Some(a)) if p >= a
        ),
    };
    // One check says the same of each endpoint. What a session wrote is read in full.
    let check = |f: &DedupableFinding| f.extra.get("machineCheck").cloned();
    let text = match check(&absorbed).is_some() && check(&absorbed) == check(&primary) {
        true => "",
        false => absorbed.body.trim(),
    };
    let told = |text: &str| primary.title == text || primary.body.contains(text);
    if primary.category != "endpoint" && !(told(&absorbed.title) && told(text)) {
        let (severity, status, title) = (&absorbed.severity, &absorbed.status, &absorbed.title);
        let also = format!("Also on this weakness ({severity}, {status}): {title}\n{text}");
        primary.body = format!("{}\n\n{}", primary.body, also.trim_end());
    }
    let tags = union(primary.tags.iter().chain(&absorbed.tags));
    let mut evidence_ids = union(
        primary
            .evidence_ids
            .iter()
            .chain(&absorbed.evidence_ids)
            .chain(request_id_of(&primary))
            .chain(request_id_of(&absorbed)),
    );
    evidence_ids.truncate(12);

    primary.tags = tags;
    primary.evidence_ids = evidence_ids;
    primary.created_at = primary.created_at.min(absorbed.created_at);
    // Together they never say less than one of them.
    if left_standing(&absorbed) > left_standing(&primary) {
        if let Some(checked) = absorbed.extra.get("checkedAgain") {
            let checked = checked.clone();
            primary.extra.insert("checkedAgain".to_owned(), checked);
        } else {
            primary.extra.shift_remove("checkedAgain");
        }
    }
    if !primary_outranks {
        // The status goes with the severity: a proven note does not prove what the other
        // one only guesses.
        if !proven(&primary) {
            primary.status = absorbed.status;
        }
        primary.severity = absorbed.severity;
    }
    primary
}

fn evidence_ids_of(f: &DedupableFinding) -> impl Iterator<Item = &String> {
    request_id_of(f).into_iter().chain(&f.evidence_ids)
}

// Two findings are DIFFERENT claims only when both carry a known, distinct vuln
// class — then a shared evidence id (a request both cite) must not merge them
// (e.g. an ACL bypass and a JWT forgery that both reference /get_ticket).
fn class_conflict(a: &DedupableFinding, b: &DedupableFinding) -> bool {
    matches!((vuln_class_of(a), vuln_class_of(b)), (Some(ca), Some(cb)) if ca != cb)
}

/// Whether one of the two is proven and the other one claims more. As one finding the
/// claim would be gone.
fn claims_more(a: &DedupableFinding, b: &DedupableFinding) -> bool {
    let (proof, claim) = match (proven(a), proven(b)) {
        (true, false) => (a, b),
        (false, true) => (b, a),
        _ => return false,
    };
    severity_rank(&claim.severity) > severity_rank(&proof.severity)
}

pub fn merge_duplicate_endpoints(list: Vec<DedupableFinding>) -> MergeResult {
    merge_duplicates(list, |_, _, _| false, |_, _| false)
}

/// [`merge_duplicate_endpoints`] that keeps two apart when `differ` knows that they are
/// about two weaknesses, and makes one of two when `same` knows that they are about one,
/// whatever their keys are. `differ` is told whether a request is all that they share.
/// `same` gets the places of the two in `list`.
pub fn merge_duplicates(
    list: Vec<DedupableFinding>,
    differ: impl Fn(&DedupableFinding, &DedupableFinding, bool) -> bool,
    same: impl Fn(usize, usize) -> bool,
) -> MergeResult {
    let total = list.len();
    let mut reps: Vec<DedupableFinding> = Vec::new();
    // The findings behind each rep. It shows the fields of one of them, and a new one must
    // not differ from any.
    let mut behind: Vec<Vec<DedupableFinding>> = Vec::new();
    // Their places in `list`.
    let mut places: Vec<Vec<usize>> = Vec::new();
    // Findings that `differ` keeps apart can share a key or a request.
    let mut by_key: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_evidence: HashMap<String, Vec<usize>> = HashMap::new(); // requestId/evidenceId → rep indices

    for (place, f) in list.into_iter().enumerate() {
        // What is wrong with the whole host has no endpoint of its own.
        let host_wide = vuln_class_of(&f).is_some_and(|class| HOST_WIDE_CLASSES.contains(&class));
        let apart = |at: usize, by_request: bool| {
            let accepted = |f: &DedupableFinding| f.status == "accepted_risk";
            let Some((rep, all)) = reps.get(at).zip(behind.get(at)) else {
                return true;
            };
            f.category != "endpoint"
                && (accepted(rep) != accepted(&f)
                    || if host_wide && !by_request {
                        claims_more(rep, &f)
                    } else {
                        all.iter().any(|one| differ(one, &f, by_request))
                    })
        };
        let mut found = dedup_key_of(&f).and_then(|key| {
            let known = by_key.get(&key)?;
            known.iter().rev().copied().find(|&at| !apart(at, false))
        });
        // Fallback: a vuln-like finding sharing a request/evidence id with an earlier
        // one is the same claim restated — unless they are distinctly classed.
        if found.is_none() && f.category != "endpoint" {
            found = evidence_ids_of(&f).find_map(|e| {
                by_evidence.get(e)?.iter().copied().find(|&cand| {
                    let rep = reps.get(cand);
                    rep.is_some_and(|rep| !class_conflict(rep, &f)) && !apart(cand, true)
                })
            });
        }
        if found.is_none() && f.category != "endpoint" {
            let accepted = |f: &DedupableFinding| f.status == "accepted_risk";
            let mut fitting = (0..reps.len()).filter(|&at| {
                accepted(&reps[at]) == accepted(&f)
                    && places[at].iter().all(|&one| same(one, place))
            });
            // One that fits two of them is about nobody knows which.
            found = fitting.next().filter(|_| fitting.next().is_none());
        }
        let idx = found.unwrap_or(reps.len());
        match reps.get_mut(idx).zip(behind.get_mut(idx)) {
            Some((slot, all)) => {
                all.push(f.clone());
                places[idx].push(place);
                *slot = absorb_finding(std::mem::take(slot), f);
            }
            None => {
                behind.push(vec![f.clone()]);
                places.push(vec![place]);
                reps.push(f);
            }
        }
        let Some(rep) = reps.get(idx) else { continue };
        if let Some(key) = dedup_key_of(rep) {
            let known = by_key.entry(key).or_default();
            known.retain(|&at| at != idx);
            known.push(idx);
        }
        // Evidence index is the fallback signal for vuln-like findings only; endpoint
        // inventory already dedups by host+path and must not absorb a vuln.
        if rep.category != "endpoint" {
            for e in evidence_ids_of(rep) {
                let known = by_evidence.entry(e.clone()).or_default();
                if !known.contains(&idx) {
                    known.push(idx);
                }
            }
        }
    }
    MergeResult {
        merged_away: total.saturating_sub(reps.len()),
        merged: reps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The TypeScript helper's defaults; tests override fields with struct update syntax.
    fn f(title: &str, body: &str) -> DedupableFinding {
        DedupableFinding {
            id: "t".into(),
            title: title.into(),
            body: body.into(),
            category: "endpoint".into(),
            severity: "low".into(),
            status: "candidate".into(),
            created_at: 1_700_000_000_000,
            ..DedupableFinding::default()
        }
    }

    #[test]
    fn a_token_claim_has_the_jwt_tag_and_names_no_other_weakness() {
        let claim = |title: &str, tags: &[&str]| {
            is_token_claim(&DedupableFinding {
                tags: strs(tags),
                ..vuln(title, "")
            })
        };
        assert!(claim("alg none is accepted: auth bypass", &["jwt"]));
        assert!(claim("Weak secret", &["jwt_weak_secret"]));
        assert!(claim("POST /logout: JWT RS/HS key confusion", &["jwt"]));
        for (title, tags) in [
            ("JWT in a header", &["auth"][..]),
            ("BOLA on /orders with any token", &["jwt"]),
            ("Orders readable by another user", &["jwt", "idor"]),
            ("Served without a token", &["broken_auth", "jwt"]),
            (
                "POST /logout 후에도 출입증이 그대로 통함",
                &["session", "jwt"],
            ),
            ("Token works after logout", &["jwt"]),
            (
                "POST /logout: token still works",
                &["session-invalidation", "jwt"],
            ),
        ] {
            assert!(!claim(title, tags), "{title}");
        }
        let inventory = DedupableFinding {
            tags: strs(&["jwt"]),
            ..f("GET /api/me takes a JWT", "")
        };
        assert!(!is_token_claim(&inventory));
    }

    fn vuln(title: &str, body: &str) -> DedupableFinding {
        DedupableFinding {
            category: "vuln".into(),
            ..f(title, body)
        }
    }

    fn strs(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn sorted(items: &[String]) -> Vec<String> {
        let mut out = items.to_vec();
        out.sort();
        out
    }

    // ── endpointKeyOf ───────────────────────────────────────────────────────

    #[test]
    fn same_host_and_path_give_same_key() {
        let a = endpoint_key_of(&f("댓글 API", "GET https://site.com/api/comments?slug=x"));
        let b = endpoint_key_of(&f("site.com — comments API (/api/comments)", "다른 관측"));
        assert_eq!(a.as_deref(), Some("site.com/api/comments"));
        assert_eq!(b.as_deref(), Some("site.com/api/comments"));
    }

    #[test]
    fn uses_first_absolute_path_as_key_when_no_url() {
        let k = endpoint_key_of(&f("calc — 비인증 API (/api/comments)", "관측만"));
        assert_eq!(k.as_deref(), Some("/api/comments"));
    }

    #[test]
    fn a_report_over_all_sites_merges_no_two_of_them() {
        for (title, category) in [
            ("GET /api/users", "endpoint"),
            ("Next.js route (/api/users)", "endpoint"),
            ("Calls https://cdn.test/v1/users", "endpoint"),
            ("SQL injection in /api/users", "vuln"),
            ("Open CORS on /api/users", "vuln"),
            // Of the class that has one key for a whole host.
            ("CORS answers the Origin https://evil.example", "vuln"),
        ] {
            let of = |id: &str, origin: &str| {
                let mut found = f(title, "seen in the traffic");
                found.id = id.to_owned();
                found.category = category.to_owned();
                found.extra.insert("origin".to_owned(), origin.into());
                found
            };
            let list = vec![
                of("1", "localhost:8099"),
                of("2", "b.test"),
                of("3", "127.0.0.1:8099"),
            ];
            let whole = merge_duplicates(list, |_, _, _| false, |_, _| false);
            let ids: Vec<&str> = whole.merged.iter().map(|f| f.id.as_str()).collect();
            assert_eq!(ids, ["1", "2"], "{title}");
        }
    }

    #[test]
    fn same_host_with_different_port_counts_as_different_site() {
        let a = endpoint_key_of(&f("A", "http://localhost:1337/api/x"));
        let b = endpoint_key_of(&f("B", "http://localhost:8080/api/x"));
        assert_eq!(a.as_deref(), Some("localhost:1337/api/x"));
        assert_eq!(b.as_deref(), Some("localhost:8080/api/x"));
    }

    #[test]
    fn non_endpoint_category_has_no_key() {
        let k = endpoint_key_of(&vuln("SQLi in /api/comments", "https://x.com/api/comments"));
        assert_eq!(k, None);
    }

    // ── vulnKeyOf — host-wide issues ignore the path ────────────────────────

    #[test]
    fn missing_security_headers_group_under_one_host_key_across_endpoints() {
        let a = vuln_key_of(&vuln(
            "Missing security headers (CSP/HSTS) on GET /api/v3/profile",
            "http://127.0.0.1:8779/api/v3/profile",
        ));
        let b = vuln_key_of(&vuln(
            "Security response headers absent on /api/v3/items",
            "http://127.0.0.1:8779/api/v3/items",
        ));
        assert_eq!(a.as_deref(), Some("vulnlike|headers|127.0.0.1:8779"));
        assert_eq!(a, b);
    }

    #[test]
    fn wildcard_cors_class_is_caught_and_grouped_per_host() {
        let a = vuln_key_of(&vuln(
            "Wildcard CORS (ACAO: *) on /api/v3/login",
            "http://127.0.0.1:8779/api/v3/login",
        ));
        let b = vuln_key_of(&vuln(
            "Wildcard CORS on authenticated /api/v3/profile",
            "http://127.0.0.1:8779/api/v3/profile",
        ));
        assert_eq!(a.as_deref(), Some("vulnlike|cors|127.0.0.1:8779"));
        assert_eq!(a, b);
    }

    #[test]
    fn per_endpoint_vulns_stay_separate_when_paths_differ() {
        let a = vuln_key_of(&vuln(
            "Path traversal (LFI) on GET /api/v3/file",
            "http://127.0.0.1:8779/api/v3/file",
        ));
        let b = vuln_key_of(&vuln(
            "Reflected XSS on /api/v3/echo",
            "http://127.0.0.1:8779/api/v3/echo",
        ));
        assert_ne!(a, b);
        assert!(a.is_some_and(|k| k.contains("/api/v3/file")));
    }

    #[test]
    fn host_wide_merge_keeps_highest_severity() {
        let list = vec![
            vuln(
                "Wildcard CORS on static /assets/app.js",
                "http://127.0.0.1:8779/assets/app.js",
            ),
            DedupableFinding {
                severity: "medium".into(),
                ..vuln(
                    "Wildcard CORS on /api/v3/login lets any origin read the admin token",
                    "http://127.0.0.1:8779/api/v3/login — longer body wins primary",
                )
            },
        ];
        let MergeResult {
            merged,
            merged_away,
        } = merge_duplicate_endpoints(list);
        assert_eq!(merged_away, 1);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged.first().map(|m| m.severity.as_str()), Some("medium"));
    }

    /// The rule that made one of two can be wrong, so the user reads both.
    #[test]
    fn what_is_joined_keeps_the_text_of_both() {
        let of = |id: &str, title: &str, body: &str, check: Option<&str>| {
            let mut f = f(id, body);
            f.title = title.to_owned();
            f.category = "vuln".to_owned();
            f.extra
                .extend(check.map(|check| ("machineCheck".to_owned(), check.into())));
            f
        };
        let merged = |list: Vec<DedupableFinding>| {
            let mut merged = merge_duplicates(list, |_, _, _| false, |_, _| true).merged;
            assert_eq!(merged.len(), 1);
            merged.remove(0).body
        };
        let coupon = of(
            "A",
            "the coupon stays",
            "It is still there after the refund.",
            None,
        );
        let fee = of("B", "the fee is skipped", "No fee.", None);
        let body = merged(vec![coupon.clone(), fee, coupon.clone()]);
        assert!(
            body.starts_with("It is still there after the refund.\n\nAlso on"),
            "{body}"
        );
        assert!(body.ends_with("): the fee is skipped\nNo fee."), "{body}");
        // The same title with another text, and one check that says the same of two endpoints.
        let again = of("C", "the coupon stays", "Also twice.", None);
        assert!(merged(vec![coupon, again]).ends_with("the coupon stays\nAlso twice."));
        let hits =
            ["/a", "/b"].map(|at| of(at, &format!("cors at {at}"), "The long text.", Some("cors")));
        let body = merged(hits.into());
        assert_eq!(body.matches("The long text.").count(), 1, "{body}");
        assert!(body.ends_with("cors at /b"), "{body}");
    }

    // ── mergeDuplicateEndpoints ─────────────────────────────────────────────

    #[test]
    fn merges_3_same_endpoint_findings_into_1_and_combines_evidence() {
        let list = vec![
            DedupableFinding {
                evidence_ids: strs(&["1"]),
                tags: strs(&["a"]),
                ..f("A", "GET https://x.com/api/comments — 짧은 관측")
            },
            DedupableFinding {
                evidence_ids: strs(&["2"]),
                tags: strs(&["b"]),
                severity: "medium".into(),
                ..f(
                    "B",
                    "x.com — comments (/api/comments)\n훨씬 더 긴 관측 본문이라 이게 primary 가 된다",
                )
            },
            DedupableFinding {
                evidence_ids: strs(&["3"]),
                ..f("C", "https://x.com/api/comments?slug=y 중간")
            },
        ];
        let MergeResult {
            merged,
            merged_away,
        } = merge_duplicate_endpoints(list);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged_away, 2);
        let only = merged.first().cloned().unwrap_or_default();
        assert!(only.body.contains("primary"));
        assert_eq!(sorted(&only.evidence_ids), ["1", "2", "3"]);
        assert_eq!(sorted(&only.tags), ["a", "b"]);
        assert_eq!(only.severity, "medium");
    }

    #[test]
    fn does_not_merge_different_endpoints() {
        let list = vec![
            f("A", "https://x.com/api/users"),
            f("B", "https://x.com/api/orders"),
        ];
        let MergeResult {
            merged,
            merged_away,
        } = merge_duplicate_endpoints(list);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged_away, 0);
    }

    #[test]
    fn vulns_of_different_class_not_merged_even_on_same_url() {
        let list = vec![
            vuln("SQLi in /api/q", "https://x.com/api/q"),
            vuln("IDOR in /api/q", "https://x.com/api/q"),
        ];
        assert_eq!(merge_duplicate_endpoints(list).merged.len(), 2);
    }

    // ── vulnKeyOf — workers that saw the same sink (TimeKORP r5 regression) ──

    #[test]
    fn xss_3_findings_with_same_class_endpoint_param_give_same_key() {
        let titles = [
            "Reflected XSS via `format` param — GET http://localhost:1337/ (\"Time\" app)",
            "Reflected XSS: GET localhost:1337/?format= reflects strftime output into HTML unescaped",
            "Reflected XSS in `format` parameter",
        ];
        let bodies = [
            "The `format` query parameter is reflected into the `<h1>`.",
            "**Target:** `GET http://localhost:1337/?format=<value>`.",
            "Reflected XSS confirmed on GET http://localhost:1337/?format=.",
        ];
        let keys: std::collections::HashSet<Option<String>> = titles
            .iter()
            .zip(bodies)
            .map(|(title, body)| {
                vuln_key_of(&DedupableFinding {
                    tags: strs(&["xss"]),
                    ..vuln(title, body)
                })
            })
            .collect();
        assert_eq!(keys.len(), 1);
    }

    #[test]
    fn merging_3_xss_keeps_1_max_severity_promotes_validated_unions_evidence() {
        let list = vec![
            DedupableFinding {
                severity: "high".into(),
                status: "validated".into(),
                evidence_ids: strs(&["1"]),
                ..vuln(
                    "Reflected XSS via `format` param",
                    "GET http://localhost:1337/?format= 가 이스케이프 없이 반사 — 관측 A",
                )
            },
            DedupableFinding {
                severity: "high".into(),
                evidence_ids: strs(&["2"]),
                ..vuln(
                    "Reflected XSS: GET http://localhost:1337/?format= unescaped",
                    "관측 B",
                )
            },
            DedupableFinding {
                severity: "medium".into(),
                evidence_ids: strs(&["3"]),
                ..vuln(
                    "Reflected XSS in `format` parameter",
                    "http://localhost:1337/?format=<script> 반사 확인 — 관측 C",
                )
            },
        ];
        let MergeResult {
            merged,
            merged_away,
        } = merge_duplicate_endpoints(list);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged_away, 2);
        let only = merged.first().cloned().unwrap_or_default();
        assert_eq!(only.severity, "high");
        assert_eq!(only.status, "validated");
        assert_eq!(sorted(&only.evidence_ids), ["1", "2", "3"]);
    }

    #[test]
    fn the_proven_side_decides_the_severity_of_a_merge() {
        let claim = |body: &str, severity: &str, status: &str| DedupableFinding {
            severity: severity.into(),
            status: status.into(),
            ..vuln("Reflected XSS: GET http://h/?format= unescaped", body)
        };
        let guess = || claim("a guess", "critical", "candidate");
        let longer = || claim("a guess with the longer text", "critical", "candidate");
        for (list, expected) in [
            (
                vec![guess(), claim("proven", "low", "confirmed")],
                ("low", "confirmed"),
            ),
            (
                vec![claim("proven", "low", "validated"), longer()],
                ("low", "validated"),
            ),
            // A note without a severity proves none, whichever text is the longer one.
            (
                vec![longer(), claim("note", "info", "validated")],
                ("critical", "candidate"),
            ),
            (
                vec![guess(), claim("a longer note", "info", "validated")],
                ("critical", "candidate"),
            ),
            (
                vec![
                    claim("a", "high", "confirmed"),
                    claim("bb", "low", "validated"),
                ],
                ("high", "validated"),
            ),
        ] {
            let merged = merge_duplicate_endpoints(list).merged;
            assert_eq!(merged.len(), 1);
            assert_eq!((&*merged[0].severity, &*merged[0].status), expected);
        }
    }

    /// Three findings with one key: two of them are one weakness, or `any` can be either of
    /// the others.
    #[test]
    fn a_finding_is_compared_with_every_one_that_has_its_key() {
        let apart = |a: &DedupableFinding, b: &DedupableFinding, _: bool| {
            let of = |f: &DedupableFinding| f.id.clone();
            of(a) != "any" && of(b) != "any" && of(a) != of(b)
        };
        for (ids, rows) in [
            (["one", "two", "one"], 2),
            (["one", "one", "two"], 2),
            // The rep shows the fields of `any`, and the group is about `one`.
            (["any", "one", "two"], 2),
        ] {
            for shared in ["GET http://h/p", "seen"] {
                let of = |id: &&str| DedupableFinding {
                    id: (*id).into(),
                    evidence_ids: vec!["r-1".into()],
                    ..vuln("Reflected XSS", shared)
                };
                let list = ids.iter().map(of).collect();
                let merged = merge_duplicates(list, apart, |_, _| false).merged;
                assert_eq!(merged.len(), rows, "{ids:?} {shared}");
            }
        }
    }

    #[test]
    fn a_merge_never_hides_a_higher_claim_or_takes_in_an_accepted_risk() {
        let claim = |title: &str, severity: &str, status: &str| DedupableFinding {
            severity: severity.into(),
            status: status.into(),
            ..vuln(title, "GET http://h/a")
        };
        // CORS is about the whole host: these two are at two endpoints.
        let public = || claim("CORS: GET http://h/a", "low", "validated");
        let account = |severity: &str| claim("CORS: GET http://h/me", severity, "candidate");
        let xss = |status: &str| claim("Reflected XSS: GET http://h/?q=", "low", status);
        for (list, rows) in [
            (vec![public(), account("medium")], 2),
            (vec![account("medium"), public()], 2),
            (vec![public(), account("low")], 1),
            (vec![xss("accepted_risk"), xss("candidate")], 2),
            (vec![xss("accepted_risk"), xss("accepted_risk")], 1),
        ] {
            let merged = merge_duplicate_endpoints(list.clone()).merged;
            assert_eq!(merged.len(), rows, "{list:?}");
        }
    }

    #[test]
    fn missing_security_headers_candidate_and_validated_pair_merge_into_one() {
        let list = vec![
            DedupableFinding {
                severity: "medium".into(),
                status: "validated".into(),
                ..vuln(
                    "Missing security headers (no CSP / HSTS / X-Frame-Options / nosniff) — http://localhost:1337/",
                    "No Content-Security-Policy (high).",
                )
            },
            DedupableFinding {
                severity: "medium".into(),
                status: "candidate".into(),
                tags: strs(&["headers", "csp"]),
                ..vuln(
                    "localhost:1337 (\"Time\" app) ships no security response headers (CSP/HSTS/XFO/nosniff)",
                    "`http://localhost:1337/` document responses carry none.",
                )
            },
        ];
        let merged = merge_duplicate_endpoints(list).merged;
        assert_eq!(merged.len(), 1);
        assert_eq!(merged.first().map(|m| m.status.as_str()), Some("validated"));
    }

    #[test]
    fn same_xss_class_with_different_param_is_separate_finding() {
        let a = vuln_key_of(&vuln(
            "XSS in `q` parameter",
            "GET https://x.com/search?q=1",
        ));
        let b = vuln_key_of(&vuln(
            "XSS in `lang` parameter",
            "GET https://x.com/search?lang=en",
        ));
        assert_ne!(a, b);
    }

    #[test]
    fn vuln_with_unknown_class_is_not_merged() {
        assert_eq!(
            vuln_key_of(&vuln("이상한 동작 관찰", "https://x.com/a")),
            None
        );
    }

    #[test]
    fn auth_and_secret_categories_still_not_merged() {
        let auth = |title: &str| DedupableFinding {
            category: "auth".into(),
            ..f(title, "https://x.com/a")
        };
        let list = vec![auth("broken auth"), auth("broken auth again")];
        assert_eq!(merge_duplicate_endpoints(list).merged.len(), 2);
    }

    #[test]
    fn category_other_missing_header_duplicates_also_merge() {
        let other = |title: &str, body: &str, severity: &str| DedupableFinding {
            category: "other".into(),
            severity: severity.into(),
            ..f(title, body)
        };
        let list = vec![
            other(
                "Missing security headers on localhost:1337 (no CSP/HSTS/X-Frame-Options/nosniff)",
                "security_inspect on http://localhost:1337/ returned none.",
                "medium",
            ),
            other(
                "Missing HTTP security headers on localhost:1337 app root (no CSP, HSTS, X-Frame-Options, nosniff)",
                "all responses from http://localhost:1337/ omit them.",
                "low",
            ),
        ];
        let merged = merge_duplicate_endpoints(list).merged;
        assert_eq!(merged.len(), 1);
        assert_eq!(merged.first().map(|m| m.severity.as_str()), Some("medium"));
    }

    // ── isScanNoise ─────────────────────────────────────────────────────────

    #[test]
    fn false_positive_status_is_noise() {
        assert!(is_scan_noise::<&str>("false_positive", &[]));
    }

    #[test]
    fn negative_tag_is_noise_regardless_of_status() {
        assert!(is_scan_noise("candidate", &["broken_auth", "negative"]));
        assert!(is_scan_noise("validated", &["Negative"]));
    }

    #[test]
    fn real_candidate_or_validated_finding_is_not_noise() {
        assert!(!is_scan_noise("candidate", &["ssrf"]));
        assert!(!is_scan_noise("validated", &["sqli"]));
    }

    // ── mergeDuplicateEndpoints — evidence-based dedup (LockTalk cross-bucket dupes) ──

    #[test]
    fn merges_same_class_restatements_sharing_request_id_into_one() {
        let list = vec![
            DedupableFinding {
                severity: "medium".into(),
                status: "validated".into(),
                request_id: Some("75207.72".into()),
                tags: strs(&["access-control-bypass"]),
                ..vuln(
                    "Proxy deny-rule bypass on /api/v1/get_ticket (// prefix)",
                    "ACL bypass via //",
                )
            },
            DedupableFinding {
                severity: "low".into(),
                status: "candidate".into(),
                evidence_ids: strs(&["75207.72"]),
                tags: strs(&["haproxy"]),
                ..vuln(
                    "HAProxy ACL bypass: double-slash reaches /api/v1/get_ticket",
                    "same // technique, longer body so it becomes primary",
                )
            },
        ];
        let MergeResult {
            merged,
            merged_away,
        } = merge_duplicate_endpoints(list);
        assert_eq!(merged_away, 1);
        assert_eq!(merged.len(), 1);
        let only = merged.first().cloned().unwrap_or_default();
        assert_eq!(only.severity, "medium");
        assert_eq!(only.status, "validated");
    }

    #[test]
    fn keeps_different_known_classes_apart_even_with_same_request_id() {
        let list = vec![
            DedupableFinding {
                severity: "medium".into(),
                request_id: Some("75207.72".into()),
                ..vuln(
                    "HAProxy ACL bypass reaches /api/v1/get_ticket",
                    "access-control bypass",
                )
            },
            DedupableFinding {
                severity: "critical".into(),
                evidence_ids: strs(&["75207.72"]),
                ..vuln(
                    "python_jwt token forgery (CVE-2022-39227) on /api/v1/flag",
                    "JWS confusion forges admin",
                )
            },
        ];
        let MergeResult {
            merged,
            merged_away,
        } = merge_duplicate_endpoints(list);
        assert_eq!(merged_away, 0);
        assert_eq!(merged.len(), 2);
    }

    #[test]
    fn recognizes_new_classes_acl_path_normalization_and_jwt_forgery() {
        let acl = vuln_key_of(&vuln(
            "Proxy deny-rule bypass (path normalization) on http://h/api/v1/get_ticket",
            "",
        ));
        let jwt = vuln_key_of(&vuln(
            "python_jwt token forgery on http://h/api/v1/flag",
            "",
        ));
        assert!(acl.is_some_and(|k| k.contains("|accesscontrol|")));
        assert!(jwt.is_some_and(|k| k.contains("|jwt|")));
    }

    #[test]
    fn endpoint_inventory_not_absorbed_even_when_sharing_evidence_with_vuln() {
        let list = vec![
            DedupableFinding {
                request_id: Some("9.1".into()),
                severity: "high".into(),
                ..vuln("JWT forgery on http://h/api/v1/flag", "x")
            },
            DedupableFinding {
                evidence_ids: strs(&["9.1"]),
                ..f(
                    "http://h/api/v1/flag — JWT-protected flag endpoint",
                    "inventory",
                )
            },
        ];
        assert_eq!(merge_duplicate_endpoints(list).merged.len(), 2);
    }

    // ── vulnKeyOf — path canonicalization (double-slash bypass) ─────────────

    #[test]
    fn double_slash_and_single_slash_paths_give_same_endpoint_key() {
        let a = vuln_key_of(&vuln(
            "HAProxy ACL bypass reaches http://h:1337//api/v1/get_ticket",
            "",
        ));
        let b = vuln_key_of(&vuln(
            "HAProxy ACL bypass reaches http://h:1337/api/v1/get_ticket",
            "",
        ));
        assert_eq!(a, b);
        assert!(a.is_some_and(|k| k.contains("/api/v1/get_ticket")));
    }

    // ── Rust-only: places where the regex/url crates differ from JavaScript ──

    #[test]
    fn emoji_between_words_is_not_crossed_by_one_char_wildcard() {
        // "💉" is two UTF-16 units, so /sql.?inject/ does not match in JavaScript.
        assert_eq!(vuln_key_of(&vuln("SQL💉injection", "http://h/p")), None);
        assert_eq!(
            vuln_key_of(&vuln("SQL→injection", "http://h/p")).as_deref(),
            Some("vulnlike|sqli|h/p|")
        );
    }

    #[test]
    fn caret_in_url_path_gives_same_key_as_percent_encoded_form() {
        let raw = endpoint_key_of(&f("A", "http://x.com/a^b{c}|d"));
        let encoded = endpoint_key_of(&f("B", "http://x.com/a%5Eb%7Bc%7D|d"));
        assert_eq!(raw.as_deref(), Some("x.com/a%5Eb%7Bc%7D|d"));
        assert_eq!(raw, encoded);
    }

    #[test]
    fn a_merged_finding_never_says_less_than_one_of_its_parts() {
        let checked = |id: &str, body: &str, result: Option<&str>| {
            let mut found = f("GET /api/users", &format!("https://x.com/api/users {body}"));
            found.id = id.to_owned();
            if let Some(result) = result {
                let said = serde_json::json!({ "result": result, "at": 1 });
                found.extra.insert("checkedAgain".to_owned(), said);
            }
            found
        };
        // The one that leaves more standing comes first. Of the last two one was not checked.
        let order = [
            Some("stillThere"),
            Some("sameSign"),
            Some("signedOut"),
            None,
            Some("notFound"),
        ];
        let pairs = (0..order.len()).flat_map(|a| (0..order.len()).map(move |b| (a, b)));
        for (a, b) in pairs {
            let (first, second, whole) = (order[a], order[b], order[a.min(b)]);
            // The one with the longer text leads.
            for bodies in [
                ["long ".repeat(9), String::new()],
                [String::new(), "long ".repeat(9)],
            ] {
                let list = vec![
                    checked("a", &bodies[0], first),
                    checked("b", &bodies[1], second),
                ];
                let result = merge_duplicate_endpoints(list);
                assert_eq!(result.merged.len(), 1);
                let said = result.merged[0].extra.get("checkedAgain");
                let said = said.and_then(|said| said["result"].as_str());
                assert_eq!(said, whole, "{first:?} {second:?}");
            }
        }
    }

    // ── Rust-only: the JSON shape that replaces the TypeScript generic ──────

    #[test]
    fn merge_keeps_other_stored_fields_and_camel_case_names() {
        let parse = |json: serde_json::Value| serde_json::from_value::<DedupableFinding>(json).ok();
        let list: Vec<DedupableFinding> = [
            parse(serde_json::json!({
                "id": "a", "title": "A", "body": "https://x.com/api/users — the longer body",
                "category": "endpoint", "severity": "low", "status": "candidate", "tags": [],
                "evidenceIds": ["1"], "requestId": "7.1", "createdAt": 20, "origin": "x.com"
            })),
            parse(serde_json::json!({
                "id": "b", "title": "B", "body": "https://x.com/api/users", "category": "endpoint",
                "severity": "low", "status": "candidate", "tags": [], "evidenceIds": [],
                "createdAt": 10, "origin": "x.com"
            })),
        ]
        .into_iter()
        .flatten()
        .collect();
        assert_eq!(list.len(), 2);
        let result = serde_json::to_value(merge_duplicate_endpoints(list)).unwrap_or_default();
        assert_eq!(
            result,
            serde_json::json!({
                "merged": [{
                    "id": "a", "title": "A", "body": "https://x.com/api/users — the longer body",
                    "category": "endpoint", "severity": "low", "status": "candidate", "tags": [],
                    "evidenceIds": ["1", "7.1"], "requestId": "7.1", "createdAt": 10, "origin": "x.com"
                }],
                "mergedAway": 1
            })
        );
    }
}
