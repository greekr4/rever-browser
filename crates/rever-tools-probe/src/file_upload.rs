//! `file_upload_probe` — unrestricted file upload / upload filter bypass for a
//! captured `multipart/form-data` upload. Two stages:
//!
//! 1. Offline: parse the captured multipart body, read the file part (filename,
//!    its `Content-Type`), classify whether the uploaded type is dangerous
//!    (script/executable → RCE, or markup → stored XSS), and note whether the
//!    captured response already exposes the stored path / URL.
//! 2. Active (loopback / lab hosts only, like `race_probe`):
//!    re-send the upload with a few filter-bypass variants, one at a time (double
//!    extension `file.php.jpg`, null-byte `file.php%00.jpg`, Content-Type
//!    mismatch `image/jpeg` on a `.php` body, `.svg` with a script, case
//!    variation `.pHp`), and for each check whether the server accepts it
//!    (2xx + stored) and whether the stored file is served back. An executable /
//!    script type that is accepted and reachable is an RCE / stored-XSS
//!    candidate: `vulnerable:true`. Variants are capped at five, no fuzzing.
//!
//! Distinct from `path_write_probe`, which tests a param whose value becomes a
//! server-side FILENAME (path traversal in the write path). This probe tests the
//! file part itself (its name, extension and Content-Type) of a multipart upload.
//!
//! The bypass checklist is grounded in the public upload-filter literature
//! (Claude-BugHunter `hunt-file-upload`, CC-BY-4.0, recorded in NOTICE), not
//! invented payloads.

use std::sync::PoisonError;
use std::time::Duration;

use rever_core::traffic::Headers;
use rever_scope::fence::{is_lab_host, is_loopback_host};
use rever_scope::scope::same_site;
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{RequestSpec, build_request_spec, restore_marker, send};
use serde_json::{Value, json};
use url::Url;

use crate::args::{text, validate};
use crate::common::random_nonce;
use crate::{pretty, schema};

const SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// Script / executable extensions: a stored one of these that the server serves
/// is remote code execution.
const EXECUTABLE_EXTS: &[&str] = &[
    "php", "php3", "php4", "php5", "phtml", "pht", "phar", "jsp", "jspx", "jsw", "jsv", "asp",
    "aspx", "asa", "asax", "cer", "cgi", "pl", "py", "sh",
];

/// Markup extensions: a stored one of these served inline is stored XSS.
const MARKUP_EXTS: &[&str] = &["svg", "html", "htm", "xhtml", "xht", "shtml"];

/// Content-Type values that mean the body runs as a script on the server.
const EXECUTABLE_CTS: &[&str] = &[
    "application/x-php",
    "application/x-httpd-php",
    "text/x-php",
    "application/x-perl",
    "application/x-python",
    "application/x-sh",
    "application/x-httpd-cgi",
];

/// Content-Type values that render as markup (stored XSS when served inline).
const MARKUP_CTS: &[&str] = &["text/html", "image/svg+xml", "application/xhtml+xml"];

/// What a stored upload would be, if the server serves it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UploadRisk {
    /// Runs as server-side code when served: remote code execution.
    Executable,
    /// Renders as markup when served inline: stored XSS.
    Markup,
    /// Neither: an ordinary asset.
    Benign,
}

impl UploadRisk {
    pub fn is_dangerous(self) -> bool {
        !matches!(self, UploadRisk::Benign)
    }

    pub fn severity(self) -> &'static str {
        match self {
            UploadRisk::Executable => "critical",
            UploadRisk::Markup => "high",
            UploadRisk::Benign => "low",
        }
    }

    fn label(self) -> &'static str {
        match self {
            UploadRisk::Executable => "executable script (RCE)",
            UploadRisk::Markup => "markup (stored XSS)",
            UploadRisk::Benign => "ordinary file",
        }
    }
}

/// Classify the danger of an uploaded file from its filename and part
/// Content-Type. An extension match wins; a dangerous Content-Type on a
/// benign-looking name is caught too (the mismatch bypass).
pub fn classify_upload(filename: &str, content_type: Option<&str>) -> UploadRisk {
    // Any extension across null-byte / double-extension segments.
    let all_exts: Vec<String> = filename
        .split(['.', '\0'])
        .flat_map(|s| s.split("%00"))
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if all_exts
        .iter()
        .any(|e| EXECUTABLE_EXTS.contains(&e.as_str()))
    {
        return UploadRisk::Executable;
    }
    if all_exts.iter().any(|e| MARKUP_EXTS.contains(&e.as_str())) {
        return UploadRisk::Markup;
    }
    if let Some(ct) = content_type {
        let ct = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if EXECUTABLE_CTS.contains(&ct.as_str()) {
            return UploadRisk::Executable;
        }
        if MARKUP_CTS.contains(&ct.as_str()) {
            return UploadRisk::Markup;
        }
    }
    UploadRisk::Benign
}

/// One part of a multipart/form-data body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub name: String,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub value: String,
}

impl Part {
    fn is_file(&self) -> bool {
        self.filename.is_some()
    }
}

/// The boundary token of a multipart body: the characters after the leading
/// `--` of the first delimiter line.
pub fn extract_boundary(body: &str) -> Option<String> {
    let line = body.lines().next()?.trim_end_matches('\r');
    let token = line.strip_prefix("--")?;
    if token.is_empty() {
        None
    } else {
        Some(token.trim_end_matches("--").to_owned())
    }
}

/// Parse the parts of a multipart body. Tolerant of `\r\n` or `\n` line endings.
pub fn parse_parts(body: &str) -> Vec<Part> {
    let Some(boundary) = extract_boundary(body) else {
        return Vec::new();
    };
    let delimiter = format!("--{boundary}");
    let mut parts = Vec::new();
    for chunk in body.split(&delimiter) {
        let chunk = chunk.trim_start_matches(['\r', '\n']);
        if chunk.is_empty() || chunk.starts_with("--") {
            continue; // the closing `--` or the preamble
        }
        // Split the part headers from its body at the first blank line.
        let (head, value) = match chunk.split_once("\r\n\r\n") {
            Some(pair) => pair,
            None => match chunk.split_once("\n\n") {
                Some(pair) => pair,
                None => continue,
            },
        };
        let mut name = None;
        let mut filename = None;
        let mut content_type = None;
        for line in head.lines() {
            let line = line.trim();
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("content-disposition:") {
                name = quoted_attr(line, "name=").or(name);
                filename = quoted_attr(line, "filename=").or(filename);
            } else if let Some(ct) = lower.strip_prefix("content-type:") {
                content_type = Some(ct.trim().to_owned());
            }
        }
        parts.push(Part {
            name: name.unwrap_or_default(),
            filename,
            content_type,
            value: value.trim_end_matches(['\r', '\n']).to_owned(),
        });
    }
    parts
}

/// The quoted value of `attr` (e.g. `name="x"`) in a header line.
fn quoted_attr(line: &str, attr: &str) -> Option<String> {
    let at = line.find(attr)? + attr.len();
    let rest = &line[at..];
    let rest = rest.strip_prefix('"')?;
    rest.split('"').next().map(str::to_owned)
}

/// Serialize parts back into a multipart body with the given boundary, CRLF
/// delimited, ending with the closing `--boundary--`.
pub fn serialize_parts(boundary: &str, parts: &[Part]) -> String {
    let mut out = String::new();
    for part in parts {
        out.push_str(&format!("--{boundary}\r\n"));
        out.push_str(&format!(
            "Content-Disposition: form-data; name=\"{}\"",
            part.name
        ));
        if let Some(filename) = &part.filename {
            out.push_str(&format!("; filename=\"{filename}\""));
        }
        out.push_str("\r\n");
        if let Some(ct) = &part.content_type {
            out.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        out.push_str("\r\n");
        out.push_str(&part.value);
        out.push_str("\r\n");
    }
    out.push_str(&format!("--{boundary}--\r\n"));
    out
}

/// Whether the captured request is a multipart file upload: a `POST`/`PUT`/
/// `PATCH` whose body is multipart/form-data and carries a file part. The narrow
/// matcher the scan uses to attach `file_upload_probe` to this endpoint and no
/// other (it is given the body, not the headers, so it reads the body shape).
pub fn is_multipart_file_upload(method: &str, body: Option<&str>) -> bool {
    if !matches!(
        method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH"
    ) {
        return false;
    }
    let Some(body) = body else {
        return false;
    };
    // A multipart body carries `name="…"` disposition lines; a file part carries
    // a `filename="…"`. The space before `name=` tells a form field from the
    // `filename=` attribute (mirrors scan::body_params).
    body.contains("form-data")
        && body.contains(" name=\"")
        && body.contains("filename=\"")
        && extract_boundary(body).is_some()
}

/// The filename stem (everything before the first `.`), used to build variant
/// filenames that keep the original base name.
pub fn filename_stem(filename: &str) -> String {
    filename
        .rsplit('/')
        .next()
        .unwrap_or(filename)
        .split('.')
        .next()
        .unwrap_or("upload")
        .to_owned()
}

/// Whether the captured response exposes the stored file's path or URL: the
/// uploaded `filename` appears in the response, or an upload-directory path does.
pub fn exposes_stored_path(response_body: &str, filename: &str) -> bool {
    if !filename.is_empty() && response_body.contains(filename) {
        return true;
    }
    let lower = response_body.to_ascii_lowercase();
    ["/uploads/", "/upload/", "/files/", "/media/", "/avatars/"]
        .iter()
        .any(|dir| lower.contains(dir))
}

/// One filter-bypass variant: a rewritten filename and Content-Type, and what it
/// would be if the server stored and served it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadVariant {
    pub label: &'static str,
    pub filename: String,
    pub content_type: String,
    pub risk: UploadRisk,
}

/// The bypass variants to try, at most five, one at a time. `stem` is the base
/// name (a nonce is woven in by the caller so the stored file is findable).
pub fn bypass_variants(stem: &str) -> Vec<UploadVariant> {
    vec![
        UploadVariant {
            label: "double_extension",
            filename: format!("{stem}.php.jpg"),
            content_type: "image/jpeg".to_owned(),
            risk: UploadRisk::Executable,
        },
        UploadVariant {
            label: "null_byte",
            filename: format!("{stem}.php%00.jpg"),
            content_type: "image/jpeg".to_owned(),
            risk: UploadRisk::Executable,
        },
        UploadVariant {
            label: "content_type_mismatch",
            filename: format!("{stem}.php"),
            content_type: "image/jpeg".to_owned(),
            risk: UploadRisk::Executable,
        },
        UploadVariant {
            label: "svg_script",
            filename: format!("{stem}.svg"),
            content_type: "image/svg+xml".to_owned(),
            risk: UploadRisk::Markup,
        },
        UploadVariant {
            label: "case_variation",
            filename: format!("{stem}.pHp"),
            content_type: "application/octet-stream".to_owned(),
            risk: UploadRisk::Executable,
        },
    ]
}

/// The file content for a variant: a PHP echo for executable variants, an SVG
/// `<script>` for the markup variant. `marker` is a unique nonce the stored file
/// is searched for when re-fetched.
fn variant_body(risk: UploadRisk, marker: &str) -> String {
    match risk {
        UploadRisk::Markup => {
            format!("<svg xmlns=\"http://www.w3.org/2000/svg\"><script>/*{marker}*/</script></svg>")
        }
        _ => format!("<?php echo '{marker}'; ?>"),
    }
}

/// The outcome of sending and re-fetching one variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VariantOutcome {
    pub label: String,
    pub filename: String,
    pub risk: UploadRisk,
    /// The upload returned 2xx and looks stored.
    pub accepted: bool,
    /// The stored file was fetched back and served our marker.
    pub reachable: bool,
    /// The address on another host that the answer names for the file. It was not fetched:
    /// that host is not under test.
    pub elsewhere: Option<String>,
}

impl VariantOutcome {
    /// A dangerous type that was accepted AND served back: an RCE / stored-XSS
    /// candidate.
    pub fn confirmed(&self) -> bool {
        self.accepted && self.reachable && self.risk.is_dangerous()
    }
}

/// The offline verdict: the captured upload was itself a dangerous type, the
/// server accepted it (2xx) and the response exposed where it landed.
pub fn offline_confirmed(risk: UploadRisk, accepted: bool, exposed: bool) -> bool {
    risk.is_dangerous() && accepted && exposed
}

/// A finding row for the endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub endpoint: String,
    pub stage: &'static str,
    pub variant: String,
    pub severity: &'static str,
    pub note: String,
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 3,
        "high" => 2,
        "medium" => 1,
        _ => 0,
    }
}

/// Keep one finding per endpoint, the most severe. Dedup by `(endpoint)` as the
/// task requires: a single upload endpoint is one finding however many variants
/// confirmed.
pub fn dedup_by_endpoint(findings: Vec<Finding>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for finding in findings {
        match out.iter_mut().find(|f| f.endpoint == finding.endpoint) {
            Some(existing) => {
                if severity_rank(finding.severity) > severity_rank(existing.severity) {
                    *existing = finding;
                }
            }
            None => out.push(finding),
        }
    }
    out
}

/// Extract an absolute URL for the stored file from the response, so the active
/// stage can fetch it back. Finds the first occurrence of `needle` (the nonce in
/// the uploaded filename), expands it to the surrounding URL / path token, and
/// resolves a root-relative path against `origin`.
pub fn stored_url_from_response(response_body: &str, origin: &str, needle: &str) -> Option<String> {
    if needle.is_empty() {
        return None;
    }
    // JSON may write a slash as `\/`.
    let response_body = &response_body.replace("\\/", "/");
    let at = response_body.find(needle)?;
    let is_boundary = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | '\\' | '`' | ',' | ';'
            )
    };
    let start = response_body[..at].rfind(is_boundary).map_or(0, |i| i + 1);
    let end = response_body[at..]
        .find(is_boundary)
        .map_or(response_body.len(), |i| at + i);
    let token = &response_body[start..end];
    if token.starts_with("http://") || token.starts_with("https://") {
        return Some(token.to_owned());
    }
    if token.starts_with("//") {
        return Some(format!("{}:{token}", origin.split(':').next()?));
    }
    if token.starts_with('/') {
        return Some(format!("{}{token}", origin.trim_end_matches('/')));
    }
    None
}

pub struct FileUploadProbe;

impl Tool for FileUploadProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "file_upload_probe",
            "Confirm unrestricted file upload / filter bypass on a captured multipart/form-data upload. Offline it reads the file part (filename, Content-Type), says whether the type is dangerous (script/executable: RCE; .svg/.html: stored XSS) and whether the captured response exposes the stored path: a dangerous type that was accepted and exposed is `vulnerable` true as it is, and nothing is sent. Else, on loopback / lab hosts only, it re-sends the upload with at most five bypass variants, one at a time (file.php.jpg, file.php%00.jpg, image/jpeg on a .php body, .svg with a script, .pHp), and checks whether each is accepted and served back: a dangerous type that is served back is `vulnerable` true, but whether it runs is not checked (its source as text counts too). For a param whose value becomes a server FILENAME use path_write_probe.",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "The captured multipart/form-data upload request (the file submit)" },
                    "active": { "type": "boolean", "description": "Also re-send the bypass variants (loopback / lab only); default true" }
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

            // Offline: the captured request and its response status / body.
            let (base, captured_2xx, response_body) = {
                let store = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                let base = match build_request_spec(&store, Some(&request_id), None) {
                    Ok(spec) => restore_marker(spec),
                    Err(error) => return err(error),
                };
                let stored = store.get(&request_id);
                let captured_2xx = stored
                    .and_then(|s| s.status)
                    .is_some_and(|status| (200..300).contains(&status));
                let response_body = stored
                    .and_then(|s| s.response_body.clone())
                    .unwrap_or_default();
                (base, captured_2xx, response_body)
            };

            let body = base.body.clone().unwrap_or_default();
            let parts = parse_parts(&body);
            let Some(file_part) = parts.iter().find(|p| p.is_file()).cloned() else {
                return ok(pretty(&json!({
                    "vulnerable": false,
                    "note": "No multipart file part (filename=\"…\") was found in the captured request. Pass the requestId of a multipart/form-data upload request.",
                })));
            };
            let filename = file_part.filename.clone().unwrap_or_default();
            let risk = classify_upload(&filename, file_part.content_type.as_deref());
            let exposed = exposes_stored_path(&response_body, &filename);
            let offline_ok = offline_confirmed(risk, captured_2xx, exposed);

            let endpoint = match Url::parse(&base.url) {
                Ok(u) => format!("{}{}", u.origin().ascii_serialization(), u.path()),
                Err(_) => base.url.clone(),
            };
            let origin = Url::parse(&base.url)
                .map(|u| u.origin().ascii_serialization())
                .unwrap_or_default();

            let mut findings: Vec<Finding> = Vec::new();
            if offline_ok {
                findings.push(Finding {
                    endpoint: endpoint.clone(),
                    stage: "offline",
                    variant: "captured".to_owned(),
                    severity: risk.severity(),
                    note: format!(
                        "The captured upload is of a dangerous type ({}) and the server accepted it with 2xx and exposed the stored path: {filename}",
                        risk.label()
                    ),
                });
            }

            // Active: re-send the bypass variants, to loopback / lab hosts only. The
            // fence of `send` holds nothing outside of a crawl or an API scan. They
            // get past a filter, so they go out only while one may exist: once the
            // captured upload itself was a dangerous file the server accepted and
            // whose path it exposed, there is nothing left to bypass.
            let mut outcomes: Vec<VariantOutcome> = Vec::new();
            let lab = is_loopback_host(&base.url) || is_lab_host(&base.url);
            if want_active && lab && !offline_ok && !boundary_missing(&body) {
                let boundary = extract_boundary(&body).unwrap_or_default();
                let nonce = random_nonce();
                let stem = format!("{}{nonce}", filename_stem(&filename));
                let content_type_header = multipart_content_type(&base.headers, &boundary);
                for variant in bypass_variants(&stem) {
                    let marker = format!("rfu{nonce}{}", variant.label);
                    let outcome = send_variant(
                        &base,
                        &parts,
                        &file_part,
                        &boundary,
                        &content_type_header,
                        &variant,
                        &marker,
                        &origin,
                    )
                    .await;
                    outcomes.push(outcome);
                }
            }

            for outcome in &outcomes {
                if outcome.confirmed() {
                    findings.push(Finding {
                        endpoint: endpoint.clone(),
                        stage: "active",
                        variant: outcome.label.clone(),
                        severity: outcome.risk.severity(),
                        note: format!(
                            "Bypass variant {} ({}) was accepted with 2xx and the stored file is served back: {} ({})",
                            outcome.label,
                            outcome.filename,
                            outcome.risk.label(),
                            if matches!(outcome.risk, UploadRisk::Executable) {
                                "RCE"
                            } else {
                                "stored XSS"
                            }
                        ),
                    });
                }
            }

            let findings = dedup_by_endpoint(findings);
            let vulnerable = !findings.is_empty();
            let kept_elsewhere = outcomes
                .iter()
                .find_map(|outcome| Some((outcome, outcome.elsewhere.as_deref()?)))
                .filter(|_| !vulnerable);

            let mut result = json!({
                "vulnerable": vulnerable,
                // In front: a scan writes down the start of the result only.
                "storedElsewhere": kept_elsewhere.map(|(_, address)| address),
                "findingsCount": findings.len(),
                "endpoint": endpoint,
                "offline": {
                    "filename": filename,
                    "partContentType": file_part.content_type,
                    "risk": risk.label(),
                    "dangerousType": risk.is_dangerous(),
                    "capturedAccepted": captured_2xx,
                    "exposesStoredPath": exposed,
                    "confirmed": offline_ok,
                },
                "activeNote": (want_active && !lab)
                    .then_some("Nothing was sent: the bypass variants go to loopback / lab hosts only"),
                "active": outcomes
                    .iter()
                    .map(|o| json!({
                        "variant": o.label,
                        "filename": o.filename,
                        "risk": o.risk.label(),
                        "accepted": o.accepted,
                        "reachable": o.reachable,
                        "storedElsewhere": o.elsewhere,
                        "confirmed": o.confirmed(),
                        "severity": o.risk.severity(),
                    }))
                    .collect::<Vec<_>>(),
                "findings": findings
                    .iter()
                    .map(|f| json!({
                        "stage": f.stage,
                        "variant": f.variant,
                        "severity": f.severity,
                        "note": f.note,
                    }))
                    .collect::<Vec<_>>(),
            });
            if let Some((outcome, address)) = kept_elsewhere {
                result["findings"] = json!([{
                    "title": format!("The site names an uploaded file of a dangerous type on another host: {address}"),
                    "status": "candidate",
                    "severity": "low",
                    "variant": outcome.label,
                    "note": format!(
                        "The answer to {} ({}) names this address. That host is not under test, so the file was not fetched. Look by hand whether it is there and is served as a page or run.",
                        outcome.filename,
                        outcome.risk.label()
                    ),
                }]);
            }
            ok(pretty(&result))
        })
    }
}

fn boundary_missing(body: &str) -> bool {
    extract_boundary(body).is_none()
}

/// The `multipart/form-data; boundary=…` header value for the re-send: the
/// captured Content-Type when it is multipart, else rebuilt from the boundary.
fn multipart_content_type(headers: &Headers, boundary: &str) -> String {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.clone())
        .filter(|value| value.to_ascii_lowercase().contains("multipart/form-data"))
        .unwrap_or_else(|| format!("multipart/form-data; boundary={boundary}"))
}

/// Send one bypass variant (the file part swapped, other fields kept) and, if it
/// is accepted, fetch the stored file back to see if it is served.
#[allow(clippy::too_many_arguments)]
async fn send_variant(
    base: &RequestSpec,
    parts: &[Part],
    file_part: &Part,
    boundary: &str,
    content_type_header: &str,
    variant: &UploadVariant,
    marker: &str,
    origin: &str,
) -> VariantOutcome {
    let swapped: Vec<Part> = parts
        .iter()
        .map(|part| {
            if part == file_part {
                Part {
                    name: part.name.clone(),
                    filename: Some(variant.filename.clone()),
                    content_type: Some(variant.content_type.clone()),
                    value: variant_body(variant.risk, marker),
                }
            } else {
                part.clone()
            }
        })
        .collect();
    let new_body = serialize_parts(boundary, &swapped);
    let mut headers = base.headers.clone();
    set_header(&mut headers, "content-type", content_type_header);
    let out = send(
        &RequestSpec {
            url: base.url.clone(),
            method: base.method.clone(),
            headers,
            body: Some(new_body),
            binary_body: base.binary_body.clone(),
        },
        SEND_TIMEOUT,
    )
    .await;
    let accepted = (200..300).contains(&out.status);
    // The answer names the file in its body, or in the address that it sends the reader to.
    let answer = if accepted {
        Some(out.body.as_str())
    } else {
        out.redirect()
    };
    let (stored, elsewhere) = answer
        .and_then(|answer| {
            stored_url_from_response(answer, origin, &variant.filename)
                .or_else(|| stored_url_from_response(answer, origin, marker))
        })
        .map_or((None, None), |stored_url| {
            if same_site(&base.url, &stored_url) {
                (Some(stored_url), None)
            } else {
                (None, Some(stored_url))
            }
        });
    let reachable = if accepted {
        match stored {
            Some(stored_url) => {
                let fetched = send(
                    &RequestSpec {
                        url: stored_url,
                        method: "GET".to_owned(),
                        ..RequestSpec::default()
                    },
                    SEND_TIMEOUT,
                )
                .await;
                (200..300).contains(&fetched.status) && fetched.body.contains(marker)
            }
            None => false,
        }
    } else {
        false
    };
    VariantOutcome {
        label: variant.label.to_owned(),
        filename: variant.filename.clone(),
        risk: variant.risk,
        accepted,
        reachable,
        elsewhere,
    }
}

/// Set (replacing any existing, case-insensitively) one header.
fn set_header(headers: &mut Headers, name: &str, value: &str) {
    if let Some((_, slot)) = headers
        .iter_mut()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
    {
        *slot = value.to_owned();
    } else {
        headers.insert(name.to_owned(), value.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOUNDARY: &str = "----WebKitFormBoundaryABC123";

    fn multipart_fixture(filename: &str, part_ct: &str, content: &str) -> String {
        format!(
            "--{BOUNDARY}\r\n\
             Content-Disposition: form-data; name=\"title\"\r\n\r\n\
             My avatar\r\n\
             --{BOUNDARY}\r\n\
             Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\
             Content-Type: {part_ct}\r\n\r\n\
             {content}\r\n\
             --{BOUNDARY}--\r\n"
        )
    }

    /// The variants are files a server could run: they go to the machines the text names.
    #[tokio::test]
    async fn the_variants_go_to_loopback_and_lab_hosts_only() {
        let probed = async |url: &str| {
            let ctx = ToolContext::for_tests();
            let captured = rever_core::traffic::RequestPatch {
                request_id: "r".to_owned(),
                url: Some(url.to_owned()),
                method: Some("POST".to_owned()),
                request_post_data: Some(multipart_fixture("a.png", "image/png", "data")),
                ..Default::default()
            };
            ctx.traffic.lock().unwrap().upsert(captured, 1);
            let answer = FileUploadProbe
                .call(&ctx, json!({ "requestId": "r" }))
                .await;
            let rever_tools_api::utils::Content::Text { text } = &answer.content[0];
            let answer: Value = serde_json::from_str(text).unwrap();
            let sent = answer["active"].as_array().unwrap().len();
            (sent, answer["activeNote"].is_string())
        };
        // Nothing listens there.
        assert_eq!(probed("http://127.0.0.1:9/upload").await, (5, false));
        assert_eq!(probed("https://upload.shop.test/upload").await, (0, true));
    }

    #[test]
    fn classify_flags_php_extension_as_executable() {
        assert_eq!(classify_upload("shell.php", None), UploadRisk::Executable);
        assert_eq!(classify_upload("x.jsp", None), UploadRisk::Executable);
        assert!(classify_upload("shell.php", None).is_dangerous());
        assert_eq!(classify_upload("shell.php", None).severity(), "critical");
    }

    #[test]
    fn classify_flags_svg_and_html_as_markup() {
        assert_eq!(classify_upload("logo.svg", None), UploadRisk::Markup);
        assert_eq!(classify_upload("page.html", None), UploadRisk::Markup);
        assert_eq!(classify_upload("page.html", None).severity(), "high");
    }

    #[test]
    fn classify_flags_dangerous_content_type_on_benign_name() {
        // Content-Type mismatch: a .jpg name but a PHP body type.
        assert_eq!(
            classify_upload("avatar.jpg", Some("application/x-php")),
            UploadRisk::Executable
        );
        assert_eq!(
            classify_upload("avatar.jpg", Some("text/html; charset=utf-8")),
            UploadRisk::Markup
        );
    }

    #[test]
    fn classify_treats_an_ordinary_image_as_benign() {
        assert_eq!(
            classify_upload("photo.jpg", Some("image/jpeg")),
            UploadRisk::Benign
        );
        assert!(!classify_upload("photo.jpg", Some("image/jpeg")).is_dangerous());
    }

    #[test]
    fn classify_catches_double_extension_and_null_byte() {
        assert_eq!(
            classify_upload("shell.php.jpg", Some("image/jpeg")),
            UploadRisk::Executable
        );
        assert_eq!(
            classify_upload("shell.php%00.jpg", Some("image/jpeg")),
            UploadRisk::Executable
        );
    }

    #[test]
    fn extract_boundary_reads_the_leading_delimiter() {
        let body = multipart_fixture("a.png", "image/png", "data");
        assert_eq!(extract_boundary(&body).as_deref(), Some(BOUNDARY));
        assert_eq!(extract_boundary("no multipart here"), None);
    }

    #[test]
    fn parse_parts_reads_fields_and_the_file_part() {
        let body = multipart_fixture("avatar.php", "application/x-php", "<?php ?>");
        let parts = parse_parts(&body);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].name, "title");
        assert_eq!(parts[0].filename, None);
        assert_eq!(parts[0].value, "My avatar");
        assert_eq!(parts[1].name, "file");
        assert_eq!(parts[1].filename.as_deref(), Some("avatar.php"));
        assert_eq!(parts[1].content_type.as_deref(), Some("application/x-php"));
        assert_eq!(parts[1].value, "<?php ?>");
    }

    #[test]
    fn serialize_parts_round_trips_a_parsed_body() {
        let body = multipart_fixture("a.png", "image/png", "bytes");
        let parts = parse_parts(&body);
        let out = serialize_parts(BOUNDARY, &parts);
        let reparsed = parse_parts(&out);
        assert_eq!(parts, reparsed);
    }

    #[test]
    fn matcher_attaches_only_to_multipart_post_with_a_file_part() {
        let body = multipart_fixture("a.png", "image/png", "bytes");
        assert!(is_multipart_file_upload("POST", Some(&body)));
        assert!(is_multipart_file_upload("PUT", Some(&body)));
        // A GET is never an upload submit.
        assert!(!is_multipart_file_upload("GET", Some(&body)));
        // A urlencoded form is not multipart.
        assert!(!is_multipart_file_upload("POST", Some("name=a&file=b.png")));
        // A multipart form with NO file part (no filename=) does not attach.
        let no_file = format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nx\r\n--{BOUNDARY}--\r\n"
        );
        assert!(!is_multipart_file_upload("POST", Some(&no_file)));
        assert!(!is_multipart_file_upload("POST", None));
    }

    #[test]
    fn filename_stem_drops_path_and_extension() {
        assert_eq!(filename_stem("avatar.png"), "avatar");
        assert_eq!(filename_stem("shell.php.jpg"), "shell");
        assert_eq!(filename_stem("/tmp/up/x.gif"), "x");
    }

    #[test]
    fn exposes_stored_path_sees_filename_or_upload_dir() {
        assert!(exposes_stored_path(
            r#"{"url":"/uploads/avatar.png"}"#,
            "avatar.png"
        ));
        assert!(exposes_stored_path(r#"{"path":"/media/x.bin"}"#, "nomatch"));
        assert!(!exposes_stored_path(r#"{"ok":true}"#, "avatar.png"));
    }

    #[test]
    fn bypass_variants_are_five_distinct_filter_evasions() {
        let variants = bypass_variants("sh");
        assert_eq!(variants.len(), 5);
        let labels: Vec<&str> = variants.iter().map(|v| v.label).collect();
        assert_eq!(
            labels,
            vec![
                "double_extension",
                "null_byte",
                "content_type_mismatch",
                "svg_script",
                "case_variation"
            ]
        );
        assert_eq!(variants[0].filename, "sh.php.jpg");
        assert_eq!(variants[1].filename, "sh.php%00.jpg");
        assert_eq!(variants[3].filename, "sh.svg");
        assert_eq!(variants[3].risk, UploadRisk::Markup);
        assert_eq!(variants[4].filename, "sh.pHp");
        // Every variant targets a dangerous served type.
        assert!(variants.iter().all(|v| v.risk.is_dangerous()));
    }

    #[test]
    fn variant_outcome_confirmed_only_when_accepted_reachable_and_dangerous() {
        let base = VariantOutcome {
            label: "x".to_owned(),
            filename: "x.php".to_owned(),
            risk: UploadRisk::Executable,
            accepted: true,
            reachable: true,
            elsewhere: None,
        };
        assert!(base.confirmed());
        assert!(
            !VariantOutcome {
                accepted: false,
                ..base.clone()
            }
            .confirmed()
        );
        assert!(
            !VariantOutcome {
                reachable: false,
                ..base.clone()
            }
            .confirmed()
        );
        assert!(
            !VariantOutcome {
                risk: UploadRisk::Benign,
                ..base
            }
            .confirmed()
        );
    }

    #[test]
    fn offline_confirmed_needs_dangerous_accepted_and_exposed() {
        assert!(offline_confirmed(UploadRisk::Executable, true, true));
        assert!(!offline_confirmed(UploadRisk::Executable, true, false));
        assert!(!offline_confirmed(UploadRisk::Executable, false, true));
        assert!(!offline_confirmed(UploadRisk::Benign, true, true));
    }

    #[test]
    fn dedup_keeps_the_most_severe_finding_per_endpoint() {
        let make = |severity: &'static str, stage: &'static str| Finding {
            endpoint: "http://a.test/upload".to_owned(),
            stage,
            variant: "v".to_owned(),
            severity,
            note: String::new(),
        };
        let out = dedup_by_endpoint(vec![
            make("high", "offline"),
            make("critical", "active"),
            make("medium", "active"),
        ]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].severity, "critical");
        assert_eq!(out[0].stage, "active");
        // Two different endpoints stay separate.
        let other = Finding {
            endpoint: "http://b.test/u".to_owned(),
            ..make("high", "offline")
        };
        assert_eq!(
            dedup_by_endpoint(vec![make("high", "offline"), other]).len(),
            2
        );
    }

    #[test]
    fn stored_url_absolute_is_returned_as_is() {
        let body = r#"{"url":"https://a.test/uploads/shABCz.php"}"#;
        assert_eq!(
            stored_url_from_response(body, "https://a.test", "shABCz.php").as_deref(),
            Some("https://a.test/uploads/shABCz.php")
        );
    }

    #[test]
    fn stored_url_on_another_host_is_read_in_each_way_to_write_it() {
        for body in [
            r#"{"url":"https:\/\/cdn.test\/u\/shABCz.php"}"#,
            r#"<img src="//cdn.test/u/shABCz.php">"#,
        ] {
            assert_eq!(
                stored_url_from_response(body, "https://a.test", "shABCz.php").as_deref(),
                Some("https://cdn.test/u/shABCz.php"),
                "{body}"
            );
        }
    }

    #[test]
    fn stored_url_relative_path_is_joined_to_origin() {
        let body = r#"{"path":"/uploads/shABCz.php","ok":true}"#;
        assert_eq!(
            stored_url_from_response(body, "https://a.test", "shABCz.php").as_deref(),
            Some("https://a.test/uploads/shABCz.php")
        );
    }

    #[test]
    fn stored_url_none_when_needle_absent_or_bare_name() {
        assert_eq!(
            stored_url_from_response(r#"{"ok":true}"#, "https://a.test", "shABCz.php"),
            None
        );
        // A bare filename with no path and no scheme cannot be fetched.
        assert_eq!(
            stored_url_from_response("stored as shABCz.php done", "https://a.test", "shABCz.php"),
            None
        );
    }

    #[test]
    fn swapping_the_file_part_keeps_the_other_fields() {
        let body = multipart_fixture("avatar.png", "image/png", "realbytes");
        let parts = parse_parts(&body);
        let file_part = parts.iter().find(|p| p.is_file()).unwrap().clone();
        let variant = &bypass_variants("avatarZ")[0];
        let swapped: Vec<Part> = parts
            .iter()
            .map(|part| {
                if *part == file_part {
                    Part {
                        name: part.name.clone(),
                        filename: Some(variant.filename.clone()),
                        content_type: Some(variant.content_type.clone()),
                        value: variant_body(variant.risk, "MARK"),
                    }
                } else {
                    part.clone()
                }
            })
            .collect();
        let reparsed = parse_parts(&serialize_parts(BOUNDARY, &swapped));
        // The non-file field is untouched.
        assert_eq!(reparsed[0].name, "title");
        assert_eq!(reparsed[0].value, "My avatar");
        // The file part now carries the bypass filename and a PHP marker body.
        assert_eq!(reparsed[1].filename.as_deref(), Some("avatarZ.php.jpg"));
        assert!(reparsed[1].value.contains("MARK"));
    }
}
