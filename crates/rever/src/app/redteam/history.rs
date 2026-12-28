//! What changed since the last Red Team scan of a host. A scan files what it found under
//! `<data dir>/redteam/` when it ends, an empty list too. The next one clears the findings of
//! its site, and its report starts with what is new, still there and not seen again.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};

use regex::{Captures, Regex};
use rever_core::sweep::is_sweep_path;
use rever_scope::findings_dedupe::{DedupableFinding, vuln_key_of};
use rever_scope::findings_scope::{HasOrigin, canonical_origin_key, filter_by_origin, origin_of};
use rever_scope::owned::owned_key;
use rever_tools_api::tool::ToolContext;
use rever_tools_redteam::findings::{
    Finding, ReportBucket, clear_findings_for_site, forget_removed, list_findings, mask_pii,
    merge_reported, removed_findings, report_bucket, reported, scan_findings,
};
use rever_tools_redteam::weakness::{Claim, Place, Same, differ};
use rever_ui_kit::i18n::Lang;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::scan::ScanRun;

/// The newest files kept of one site.
const KEEP: usize = 5;

/// The newest removed findings kept in one of them.
const KEEP_REMOVED: usize = 200;

/// The tag of a finding that both scans have, while [`compare`] works: of the findings that
/// a merge takes in, it keeps the tags.
const TWIN: &str = "in-both-scans";

/// The tag of one that was not seen again when a finding of the new scan can be it all the
/// same.
const UNCLEAR: &str = "can-be-another";

/// What a file keeps of a scan. The first files were only the list of the findings.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Past {
    /// The host it ran on. `None` when it did not get to its report.
    host: Option<String>,
    /// It was told to stop, or did not get to its report.
    stopped: bool,
    /// The pages it opened.
    pages: u32,
    /// The scan after it cleared its findings from the store.
    cleared: bool,
    findings: Vec<Finding>,
    /// Those that somebody removed: the next report has them as neither new nor gone.
    removed: Vec<Finding>,
}

/// Whether the running scan could not file the findings of the last one, so that they are
/// still in the store.
#[derive(Default)]
struct Unfiled(AtomicBool);

/// Files the findings of the site of `target` and clears them, so that the report of the scan
/// that starts at `now` lists none of them again. What cannot be filed stays in the store: an
/// old finding in a report is better than a lost one.
pub(super) fn start(ctx: &ToolContext, target: &str, now: u64) {
    let unfiled = ctx.state::<Unfiled>();
    unfiled.0.store(false, Ordering::Relaxed);
    let Some(site) = origin_of(Some(target)) else {
        return;
    };
    let rows = filter_by_origin(list_findings(ctx), Some(&site), false);
    let dir = folder(ctx);
    let newest = filed(&dir, &site).into_iter().next();
    let newest = newest.and_then(|(at, path)| Some((at, read(&path)?)));
    // The scan that cleared the findings of that file left none of its own.
    let unfinished = newest.as_ref().is_some_and(|(_, past)| past.cleared);
    let gone = removed_findings(ctx, target);
    let known = newest.as_ref().map(|(_, past)| past.removed.clone());
    let mut removed = known.unwrap_or_default();
    let stay = !rows.is_empty();
    let (at, mut past) = match newest {
        // The file of the scan that found them. Some can be changed or removed since then,
        // and what was removed is not to come back in a report.
        Some((at, past)) if past.host.is_some() && !past.cleared => {
            let findings = rows;
            (at, Past { findings, ..past })
        }
        _ if rows.is_empty() && gone.is_empty() => return,
        // All that the unfinished scan had found was removed. The report compares with the
        // file of the scan before it, which can have the same.
        Some((at, mut past)) if rows.is_empty() => {
            past.findings.retain(|f| !is_among(f, &gone));
            (at, past)
        }
        _ => {
            let past = Past {
                stopped: unfinished,
                findings: rows,
                ..Past::default()
            };
            (now, past)
        }
    };
    removed.extend(gone);
    // A second finding about a weakness that is still listed can be removed too.
    removed.retain(|f| !is_among(f, &past.findings));
    removed.drain(..removed.len().saturating_sub(KEEP_REMOVED));
    past.removed = removed;
    past.cleared = true;
    if let Err(error) = file(&dir, &site, &past, at) {
        eprintln!("[scan] the old findings of this site stay, they could not be filed: {error}");
        unfiled.0.store(stay, Ordering::Relaxed);
        return;
    }
    let cleared = clear_findings_for_site(ctx, target);
    eprintln!("[scan] filed and dropped {cleared} old finding(s) for this site");
}

/// Files what is stored of the site of `scan`, which ends at `now`, after its report was
/// written: the next report compares with this scan and not with an older one.
pub(super) fn end(ctx: &ToolContext, scan: &ScanRun, now: u64) {
    let Some(site) = origin_of(Some(scan.target())) else {
        return;
    };
    let past = Past {
        host: host_of(scan.target()),
        stopped: scan.stop_asked(),
        pages: scan.pages_seen(),
        cleared: false,
        findings: filter_by_origin(list_findings(ctx), Some(&site), false),
        removed: Vec::new(),
    };
    if let Err(error) = file(&folder(ctx), &site, &past, now) {
        eprintln!("[scan] the findings of this scan could not be filed: {error}");
    }
    // What the scan itself took back was in no report.
    forget_removed(ctx, scan.target());
}

/// The findings of `scan`: all of its site, as [`start`] cleared the older ones or could not
/// file them, and those of another host in its scope that were stored since it started.
pub(super) fn findings(ctx: &ToolContext, scan: &ScanRun) -> Vec<Finding> {
    scan_findings(ctx, scan.target(), scan.started_ms)
}

/// How the part of a report about the last scan begins.
pub(super) const SINCE: &str = "## Since the scan of ";

/// The part of the report of `scan` about the last scan of the same host, with the empty
/// line behind it. Empty when there was none.
pub(super) fn since_last_scan(ctx: &ToolContext, scan: &ScanRun, findings: &[Finding]) -> String {
    since(ctx, scan, findings, &[], u64::MAX)
}

/// [`since_last_scan`] for the finished `scan`, which filed its own findings meanwhile, when
/// somebody removed some of them and `findings` are left: the removed ones are in no list.
pub(super) fn since_without_removed(
    ctx: &ToolContext,
    scan: &ScanRun,
    findings: &[Finding],
) -> String {
    let removed = removed_findings(ctx, scan.target());
    since(ctx, scan, findings, &removed, scan.started_ms)
}

/// Compares with the newest file of the host that is not `later`, without the `removed`.
fn since(
    ctx: &ToolContext,
    scan: &ScanRun,
    findings: &[Finding],
    removed: &[Finding],
    later: u64,
) -> String {
    if ctx.state::<Unfiled>().0.load(Ordering::Relaxed) {
        return "> The findings of the last scan could not be filed, so this report still lists \
                them.\n\n"
            .to_owned();
    }
    let section = || {
        let site = origin_of(Some(scan.target()))?;
        let host = host_of(scan.target())?;
        // A site can have several hosts, and the last scan may have been of another one. When
        // its file does not say so, a finding without an address does not tell.
        let tells = |f: &Finding| site == host || !f.text("url").is_empty();
        let mut scans = filed(&folder(ctx), &site)
            .into_iter()
            .filter(|(at, _)| *at <= later)
            .filter_map(|(at, path)| {
                let mut past = read(&path)?;
                past.findings = of_host(&past.findings, &site, &host);
                past.removed = of_host(&past.removed, &site, &host);
                Some((at, past))
            });
        // The newest file has the record of what was removed, and it can be of another host.
        let mut newer = of_host(removed, &site, &host);
        let (at, mut last) = scans.find(|(_, past)| {
            let found = match &past.host {
                Some(of) => *of == host,
                None => past.findings.iter().chain(&past.removed).any(tells),
            };
            if !found {
                newer.extend_from_slice(&past.removed);
            }
            found
        })?;
        last.findings.retain(|f| !is_among(f, &newer));
        last.removed.append(&mut newer);
        let new = of_host(findings, &site, &host);
        let changes = compare(&last.findings, &last.removed, &new);
        let mut section = render(
            &changes,
            // Without a host the time of the file is the start of the scan after it.
            last.host.as_ref().map_or_else(
                || seen_last(&last.findings).max(seen_last(&last.removed)),
                |_| at,
            ),
            last.stopped,
            missed_checks(scan) || scan.pages_seen() < last.pages,
            not_called(ctx, scan, &changes),
        )?;
        if new.len() < findings.len() {
            section.push_str("_Findings on other hosts are not compared._\n\n");
        }
        Some(section)
    };
    section().unwrap_or_default()
}

/// The account that a scan makes for itself, in a path. Each scan has another one.
static OWN_ACCOUNT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"/rever_[0-9a-f]+\b").expect("constant pattern"));

/// A name in a path, up to its ending.
static NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("/([0-9A-Za-z_-]+)").expect("constant pattern"));

/// Whether a name in a path is an id that a library made up: a cuid, a ULID or a nanoid.
/// `template_path` knows numbers, hex and UUIDs. The name of a user or of an article can be
/// anything, and two of them are two addresses.
fn is_made_up(name: &str) -> bool {
    let runs = name
        .split(|c: char| !c.is_ascii_digit())
        .filter(|run| !run.is_empty())
        .count();
    let has = |of: fn(&char) -> bool| name.chars().any(|c| of(&c));
    let (lower, upper) = (has(char::is_ascii_lowercase), has(char::is_ascii_uppercase));
    let bare = name.bytes().all(|byte| byte.is_ascii_alphanumeric());
    // `aB`, `a1` and `1a`, as in no `Sprint-1-Week-2-Day-3`.
    let mixed = name.as_bytes().windows(2).filter(|pair| {
        let digits = pair.iter().filter(|byte| byte.is_ascii_digit()).count();
        (pair[0].is_ascii_lowercase() && pair[1].is_ascii_uppercase())
            || (digits == 1 && pair.iter().all(u8::is_ascii_alphanumeric))
    });
    let mixed = mixed.count() >= 5;
    // The digits of a made-up id stand all over it, and those of a name together.
    runs >= 3
        && match name.len() {
            21 => lower && upper && mixed,
            24 | 25 => lower && !upper && bare,
            26 => upper && !lower && bare,
            _ => false,
        }
}

/// `text` with the addresses in it as each scan would write them.
fn spelled_alike(text: &str) -> String {
    let text = text.replace("://www.", "://");
    let text = text.replace("://127.0.0.1", "://localhost");
    let text = OWN_ACCOUNT.replace_all(&text, "/:id");
    let text = NAME.replace_all(&text, |found: &Captures| match &found[1] {
        name if is_made_up(name) => "/:id".to_owned(),
        _ => found[0].to_owned(),
    });
    text.into_owned()
}

/// `f` as [`spelled_alike`] in all its texts.
fn alike_in_text(f: &Finding) -> Finding {
    let mut f = f.clone();
    for name in ["url", "body", "title", "machineEndpoint"] {
        if f.0.contains_key(name) {
            let text = spelled_alike(f.text(name));
            f.0.insert(name.to_owned(), text.into());
        }
    }
    f
}

/// The findings of `rows` on `host`, which spell it alike in their address. One without a
/// full address can be on each host of its `site`.
fn of_host(rows: &[Finding], site: &str, host: &str) -> Vec<Finding> {
    let here = |f: &&Finding| match host_of(f.text("url")) {
        Some(at) if f.text("url").contains("://") => at == host,
        _ => f.origin() == Some(site),
    };
    rows.iter().filter(here).map(alike_in_text).collect()
}

/// How many endpoints of the findings that were not seen again no page called while `scan`
/// ran. What a session sent by a tool leaves no call, so a finding of this scan at the
/// endpoint counts as one. The sweep goes to its own paths each time.
fn not_called(ctx: &ToolContext, scan: &ScanRun, changes: &Changes) -> usize {
    let mut gone: Vec<Place> = Vec::new();
    for f in &changes.not_seen {
        let row = Row::of(f.clone());
        // These are of the whole host, or of a token that each call can carry.
        let one_endpoint = row.host_wide().is_none() && row.field("tokenKind").is_none();
        let place = row.place.filter(|place| {
            one_endpoint
                && !is_sweep_path(place.path())
                && !gone.iter().any(|known| known.is(place))
        });
        gone.extend(place);
    }
    if gone.is_empty() {
        return 0;
    }
    let mut calls: Vec<(String, String)> = Vec::new();
    calls.extend(
        scan.tabs
            .iter()
            .map(|tab| ("GET".to_owned(), tab.url.clone())),
    );
    let capture = scan.capture.lock().unwrap();
    let entries = capture.map.entries().iter();
    calls.extend(entries.map(|ep| (ep.method.clone(), format!("{}{}", ep.origin, ep.path))));
    drop(capture);
    // The map of a scan has no documents.
    let rows = ctx.traffic.lock().unwrap().live_snapshot();
    let rows = rows.iter().filter(|row| row.started_at >= scan.started_ms);
    calls.extend(rows.map(|row| (row.method.clone(), row.url.clone())));
    let calls = calls
        .iter()
        .filter_map(|(method, url)| Place::endpoint(method, &spelled_alike(url)));
    let found = changes.new.iter().chain(&changes.still);
    let looked_at: Vec<Place> = found.filter_map(Place::of).chain(calls).collect();
    gone.retain(|place| !looked_at.iter().any(|call| call.is(place)));
    gone.len()
}

/// Whether the scan is known to have run fewer checks than a full one.
fn missed_checks(scan: &ScanRun) -> bool {
    scan.fenced()
        || scan.intensity() != "full"
        || scan.stop_asked()
        || scan.warnings > 0
        || scan.missed > 0
        || !scan.notes(Lang::En).is_empty()
}

fn folder(ctx: &ToolContext) -> PathBuf {
    ctx.data_dir.join("redteam")
}

/// Writes `past` to `<site>-<at>.json` in `dir` and removes all but the newest [`KEEP`]
/// files of the site.
fn file(dir: &Path, site: &str, past: &Past, at: u64) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("{}-{at}.json", file_name(site)));
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(past)?)
        .and_then(|()| std::fs::rename(&tmp, &path))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })?;
    for (_, old) in filed(dir, site).iter().skip(KEEP) {
        let _ = std::fs::remove_file(old);
    }
    Ok(())
}

fn file_name(site: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || c == '.' || c == '-';
    site.replace(|c: char| !safe(c), "_")
}

/// The files of `site` in `dir` with their time, the newest first.
fn filed(dir: &Path, site: &str) -> Vec<(u64, PathBuf)> {
    let site = file_name(site);
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let mut files: Vec<(u64, PathBuf)> = entries
        .filter_map(|entry| {
            let path = entry.path();
            let name = path.file_name()?.to_str()?.strip_suffix(".json")?;
            let (of, at) = name.rsplit_once('-')?;
            let at = at.parse().ok().filter(|_| of == site)?;
            Some((at, path))
        })
        .collect();
    files.sort_unstable_by(|a, b| b.cmp(a));
    files
}

fn read(path: &Path) -> Option<Past> {
    let past = |bytes: Vec<u8>| -> serde_json::Result<Past> {
        serde_json::from_slice(&bytes).or_else(|_| {
            let findings = serde_json::from_slice(&bytes)?;
            Ok(Past {
                findings,
                ..Past::default()
            })
        })
    };
    std::fs::read(path)
        .and_then(|bytes| past(bytes).map_err(std::io::Error::from))
        .inspect_err(|error| eprintln!("[scan] {} was not read: {error}", path.display()))
        .ok()
}

/// Host and port of an address, without its `www.`. One computer has several loopback names.
fn host_of(address: &str) -> Option<String> {
    let host = canonical_origin_key(owned_key(address).as_deref())?;
    Some(host.strip_prefix("www.").unwrap_or(&host).to_owned())
}

/// When a scan last said something about one of `rows`, in epoch milliseconds.
fn seen_last(rows: &[Finding]) -> u64 {
    let times = rows.iter().flat_map(|f| {
        let time = |key: &str| f.0.get(key).and_then(Value::as_f64);
        [time("createdAt"), time("seenAt")]
    });
    times.flatten().fold(0.0, f64::max) as u64
}

/// What two scans of one host found. Each weakness is there once, as in the report.
struct Changes {
    new: Vec<DedupableFinding>,
    still: Vec<DedupableFinding>,
    not_seen: Vec<DedupableFinding>,
}

/// A finding of one scan with what it is recognized by in the other one.
struct Row {
    place: Option<Place>,
    claim: Option<Claim>,
    vuln_key: Option<String>,
    address: String,
    tags: Vec<String>,
    /// Something that an owner repairs, and no note.
    weakness: bool,
    /// An entry of the inventory that names a weakness. It only counts for the other scan,
    /// where that is one.
    noted: bool,
    /// The other scan has it too.
    twin: bool,
    /// Somebody removed it from the store.
    removed: bool,
    finding: DedupableFinding,
}

impl Row {
    fn of(finding: DedupableFinding) -> Self {
        let mut tags = finding.tags.clone();
        tags.sort_unstable();
        Self {
            place: Place::of(&finding),
            claim: Claim::of(&finding).filter(Claim::is_clear),
            vuln_key: vuln_key_of(&finding),
            address: address(&finding),
            tags,
            weakness: is_weakness(&finding),
            noted: false,
            twin: false,
            removed: false,
            finding,
        }
    }

    fn field(&self, name: &str) -> Option<&str> {
        self.finding.extra.get(name)?.as_str()
    }

    fn is_checked(&self) -> bool {
        self.field("machineCheck").is_some()
    }

    /// The class of a weakness that a host has once. The name of the headers in Korean is no
    /// class of the store.
    fn host_wide(&self) -> Option<&str> {
        let key = self
            .vuln_key
            .as_deref()
            .and_then(|key| key.split('|').nth(1));
        let headers = || {
            let tagged = self.tags.iter().any(|tag| tag.ends_with("headers"));
            let named = tagged || self.finding.title.contains("보안 헤더");
            (named && self.claim.is_none()).then_some("headers")
        };
        key.filter(|class| ["headers", "cors"].contains(class))
            .or_else(headers)
    }

    /// Whether both are at one address.
    fn at(&self, other: &Self) -> bool {
        match (&self.place, &other.place) {
            // What only its address says is compared as an address: it leaves out the account
            // of a scan.
            (Some(a), Some(b)) if a.is_named() && b.is_named() => a.is(b),
            _ => !self.address.is_empty() && self.address == other.address,
        }
    }
}

fn is_weakness(f: &DedupableFinding) -> bool {
    report_bucket(&f.category, &f.severity, &f.status) != ReportBucket::Recon
}

/// Whether two findings of two scans are one weakness.
type Rule = fn(&Row, &Row) -> bool;

/// Whether one of `rows` is about the same weakness of the same host as `f`.
fn is_among(f: &Finding, rows: &[Finding]) -> bool {
    let row = |f: &Finding| reported(&[alike_in_text(f)]).pop().map(Row::of);
    let host = |f: &Finding| host_of(f.text("url"));
    let one = |other: &Finding| {
        host(f).zip(host(other)).is_none_or(|(a, b)| a == b)
            && row(f)
                .zip(row(other))
                .is_some_and(|(a, b)| same(&a, &b) || related(&a, &b))
    };
    rows.iter().any(one)
}

/// Compares what the scans stored, not the lines of their reports: the same findings do not
/// always merge into the same line. The `removed` ones of the old scan are not gone when the
/// new one does not have them, and not new when it does.
fn compare(old: &[Finding], removed: &[Finding], new: &[Finding]) -> Changes {
    let rows = |found: &[Finding]| -> Vec<Row> {
        let found = reported(found).into_iter();
        // An entry of the inventory is no weakness, but a session can file one there.
        let found = found.filter_map(|mut f| {
            let noted = f.category == "endpoint";
            if noted {
                f.category = "vuln".to_owned();
            }
            let row = Row::of(f);
            let names_one = row.weakness && row.claim.is_some();
            (!noted || names_one).then_some(Row {
                noted,
                weakness: row.weakness && !noted,
                ..row
            })
        });
        found.collect()
    };
    let (mut old, mut new) = (rows(old), rows(new));
    old.extend(rows(removed).into_iter().map(|row| Row {
        removed: true,
        ..row
    }));
    // One finding can stand for several of the other scan, but not when it is only alike.
    let rules: [(Rule, bool); 3] = [(same, true), (related, true), (alike, false)];
    for (rule, several) in rules {
        let twins = |of: &[Row], among: &[Row]| -> Vec<bool> {
            let has_twin = |a: &Row| {
                let open = among.iter().filter(|b| several || !b.twin);
                // A note can become a weakness, and a weakness a note.
                let mut open = open.filter(|b| a.weakness || b.weakness);
                open.any(|b| rule(a, b))
            };
            of.iter().map(|row| row.twin || has_twin(row)).collect()
        };
        let (of_old, of_new) = (twins(&old, &new), twins(&new, &old));
        let found = of_old.into_iter().chain(of_new);
        for (row, twin) in old.iter_mut().chain(&mut new).zip(found) {
            row.twin = twin;
        }
    }
    old.retain(|row| !row.removed && (row.twin || !row.noted));
    new.retain(|row| row.twin || !row.noted);
    let lines = |rows: Vec<Row>| -> (Vec<_>, Vec<_>) {
        let marked = rows.into_iter().map(|mut row| {
            row.finding.tags.extend(row.twin.then(|| TWIN.to_owned()));
            row.finding
        });
        let lines = merge_reported(marked.collect()).merged.into_iter();
        lines.partition(|f| f.tags.iter().any(|tag| tag == TWIN))
    };
    let (still, mut new) = lines(new);
    let (_, mut not_seen) = lines(old);
    new.retain(is_weakness);
    not_seen.retain(is_weakness);
    let rows =
        |lines: &[DedupableFinding]| -> Vec<Row> { lines.iter().cloned().map(Row::of).collect() };
    let (of_new, of_still) = (rows(&new), rows(&still));
    for f in &mut not_seen {
        let gone = Row::of(f.clone());
        let unclear = of_new.iter().any(|b| can_be(&gone, b))
            || of_still
                .iter()
                .any(|b| can_be(&gone, b) && !other_param(&gone, b));
        f.tags.extend(unclear.then(|| UNCLEAR.to_owned()));
    }
    Changes {
        new,
        still,
        not_seen,
    }
}

/// Whether two findings are about one weakness, by the rules the store joins the findings of
/// one scan with, or by their title.
fn same(a: &Row, b: &Row) -> bool {
    let both = |name: &str| a.field(name).zip(b.field(name));
    // A site has one finding per kind of token, whichever call carries it.
    if let Some((a, b)) = both("tokenKind") {
        return a == b;
    }
    // The report has one line for the headers of a server and one for its CORS, whichever
    // page a scan read them from.
    if a.host_wide().is_some() && a.host_wide() == b.host_wide() {
        return true;
    }
    if both("machineCheck").is_some_and(|(a, b)| a == b) {
        let site_wide = [a, b]
            .iter()
            .all(|row| row.field("machineEndpoint").is_none());
        let places = a.place.as_ref().zip(b.place.as_ref());
        return (site_wide || places.is_some_and(|(a, b)| a.is(b)))
            && both("param").is_none_or(|(a, b)| a == b);
    }
    if let Some((a, b)) = a.claim.as_ref().zip(b.claim.as_ref()) {
        return a.same(b) == Same::Yes;
    }
    let apart = a.address != b.address && !a.address.is_empty() && !b.address.is_empty();
    (a.vuln_key.is_some() && a.vuln_key == b.vuln_key && !differ(&a.finding, &b.finding, false))
        || (a.finding.title == b.finding.title && !apart)
}

/// Whether two findings at one address name a kind in common: "race" and "race that uses a
/// coupon twice", or two that say "no rate limit" in other words. A finding of a session can
/// also name the machine check of the other one in its tags.
fn related(a: &Row, b: &Row) -> bool {
    let named = |a: &Row, b: &Row| {
        let check = a.field("machineCheck").filter(|_| !b.is_checked());
        check.is_some_and(|check| b.tags.iter().any(|tag| tag == check))
    };
    let kinds = a.claim.as_ref().zip(b.claim.as_ref());
    a.at(b)
        && !other_param(a, b)
        && (kinds.is_some_and(|(a, b)| kin(a, b)) || named(a, b) || named(b, a))
}

/// Whether two findings that are neither [`same`] nor [`related`] can be one all the same: a
/// session words it in another way each time, and what its title says is no known kind.
fn alike(a: &Row, b: &Row) -> bool {
    let (tags_a, tags_b) = (&a.tags, &b.tags);
    if let Some((a, b)) = a.field("tokenKind").zip(b.field("tokenKind")) {
        // A token that got an `exp` can still have its weak secret, and so can one that got
        // another algorithm or issuer. A graver issue than before is new.
        const LESS: [&str; 3] = [
            "jwt_exp_missing",
            "jwt_exp_long_lived",
            "jwt_sensitive_claims",
        ];
        let graver = |tags: &[String]| -> Vec<String> {
            let named = tags.iter().filter(|tag| tag.starts_with("jwt_"));
            let graver = named.filter(|tag| !LESS.contains(&tag.as_str()));
            graver.cloned().collect()
        };
        let issue = |tag: &String| tag.starts_with("jwt_") && tags_b.contains(tag);
        let issue = tags_a.iter().any(issue) && graver(tags_a) == graver(tags_b);
        let (head_a, claims_a) = a.split_once(" claims=").unwrap_or((a, ""));
        let (head_b, claims_b) = b.split_once(" claims=").unwrap_or((b, ""));
        return head_a == head_b || (!claims_a.is_empty() && claims_a == claims_b && issue);
    }
    // Of these it is known that they are two.
    let two = (a.is_checked() && b.is_checked()) || (a.claim.is_some() && b.claim.is_some());
    !two && a.at(b) && !a.tags.is_empty() && a.tags == b.tags
}

/// Whether nothing but their words tells two findings at one address apart.
fn can_be(a: &Row, b: &Row) -> bool {
    let checks = a.field("machineCheck").zip(b.field("machineCheck"));
    let kinds = a.claim.as_ref().zip(b.claim.as_ref());
    a.at(b) && checks.is_none_or(|(a, b)| a == b) && kinds.is_none_or(|(a, b)| kin(a, b))
}

/// Whether two claims have a kind in common. A stored XSS is an XSS too.
fn kin(a: &Claim, b: &Claim) -> bool {
    let one = |a: &str, b: &str| a.starts_with(b) || b.starts_with(a);
    a.kinds.iter().any(|a| b.kinds.iter().any(|b| one(a, b)))
}

/// Whether both name a parameter, and none in common. Several are written as `a&b`.
fn other_param(a: &Row, b: &Row) -> bool {
    let names = |row: &Row| -> Option<BTreeSet<String>> {
        let named = row.claim.as_ref().and_then(|claim| claim.param.as_deref());
        let named = named.or_else(|| row.field("param"))?;
        Some(named.split('&').map(str::to_owned).collect())
    };
    let named = names(a).zip(names(b));
    named.is_some_and(|(a, b)| a.is_disjoint(&b))
}

/// The path and the names of the parameters. Empty for a finding without an address.
fn address(f: &DedupableFinding) -> String {
    let url = f.extra.get("url").and_then(Value::as_str);
    let Some(url) = url.and_then(|url| url::Url::parse(url).ok()) else {
        return String::new();
    };
    let mut names: Vec<_> = url.query_pairs().map(|(name, _)| name).collect();
    names.sort_unstable();
    names.dedup();
    let query = if names.is_empty() { "" } else { "?" };
    format!("{}{query}{}", url.path(), names.join("&"))
}

/// The section. `None` when neither scan has a weakness to list.
fn render(
    changes: &Changes,
    last: u64,
    stopped: bool,
    missed_checks: bool,
    not_called: usize,
) -> Option<String> {
    let mut groups = String::new();
    for (name, found) in [
        ("New", &changes.new),
        ("Still there", &changes.still),
        ("Not seen again", &changes.not_seen),
    ] {
        if found.is_empty() {
            continue;
        }
        groups.push_str(&format!("### {name} ({})\n\n", found.len()));
        for f in found {
            let title = mask_pii(&f.title).replace(['\r', '\n'], " ");
            let at = match address(f) {
                at if at.is_empty() => at,
                at => format!(" at `{}`", mask_pii(&at)),
            };
            let unclear = if f.tags.iter().any(|tag| tag == UNCLEAR) {
                " (can be one of the others at this address)"
            } else {
                ""
            };
            groups.push_str(&format!("- **{title}** _({})_{at}{unclear}\n", f.severity));
        }
        groups.push('\n');
    }
    if groups.is_empty() {
        return None;
    }
    if stopped {
        groups.push_str(
            "_The earlier scan was stopped before its end, so what is new here can be older._\n\n",
        );
    }
    if missed_checks {
        groups.push_str(
            "_Not every check ran in this scan, so it can miss what the earlier one found._\n\n",
        );
    } else if !changes.not_seen.is_empty() {
        groups.push_str("_Not seen again does not mean repaired._\n\n");
    }
    if not_called > 0 {
        let (endpoints, they) = match not_called {
            1 => ("endpoint", "it"),
            _ => ("endpoints", "they"),
        };
        groups.push_str(&format!(
            "_The pages of this scan did not call {not_called} {endpoints} of what was not seen \
             again, so {they} may not have been checked._\n\n"
        ));
    }
    // `2026-12-24T06:42:30.000Z` as `2026-12-24 06:42 UTC`, as in the head of the report.
    let last = rever_core::time::to_iso_string(last).unwrap_or_default();
    let last = last.get(..16).unwrap_or_default().replace('T', " ");
    Some(format!("{SINCE}{last} UTC\n\n{groups}"))
}

#[cfg(test)]
mod tests {
    use rever_tools_redteam::findings::export_scan_findings;
    use serde_json::json;

    use super::super::red_team_scan;
    use super::super::start_tests::{context, fires, started};
    use super::*;
    use crate::scan::Scratch;

    /// The report as the app writes it when `scan` ends.
    fn report(ctx: &ToolContext, scan: &ScanRun) -> String {
        let findings = findings(ctx, scan);
        since_last_scan(ctx, scan, &findings) + &export_scan_findings(ctx, scan.target(), findings)
    }

    #[test]
    fn failed_history_write_keeps_the_findings() {
        let dir = Scratch::new("no-write");
        let ctx = context(&dir);
        fires(&ctx, "sqli", "http://localhost:3000/search?q=1");
        // A file where the folder has to be.
        std::fs::write(dir.path().join("redteam"), "").unwrap();
        let scan = started(&ctx, "localhost:3000");
        assert_eq!(list_findings(&ctx).len(), 1);
        let kept = report(&ctx, &scan);
        assert!(
            kept.starts_with("> The findings of the last scan"),
            "{kept}"
        );

        // The next scan can file them again.
        std::fs::remove_file(dir.path().join("redteam")).unwrap();
        let scan = started(&ctx, "localhost:3000");
        assert!(list_findings(&ctx).is_empty());
        let filed = report(&ctx, &scan);
        assert!(filed.contains("### Not seen again (1)"), "{filed}");
    }

    #[test]
    fn first_scan_has_no_since_section() {
        let dir = Scratch::new("first");
        let ctx = context(&dir);
        // A finding of another site is no earlier scan of this one.
        fires(&ctx, "sqli", "http://localhost:4000/search?q=1");
        let scan = started(&ctx, "localhost:3000");
        fires(&ctx, "sqli", "http://localhost:3000/search?q=1");
        let findings = findings(&ctx, &scan);
        assert_eq!(since_last_scan(&ctx, &scan, &findings), "");
        assert!(!dir.path().join("redteam").exists());
    }

    #[test]
    fn an_old_finding_of_another_port_is_in_no_report_of_this_scan() {
        let _serial = crate::intercept::fence_serial();
        rever_scope::scope::set_scope(&["localhost:3000", "localhost:4000"]);
        let dir = Scratch::new("ports");
        let ctx = context(&dir);
        fires(&ctx, "cors", "http://localhost:3000/api/me");
        fires(&ctx, "sqli", "http://localhost:4000/search?q=1");
        // The times are in milliseconds.
        std::thread::sleep(std::time::Duration::from_millis(5));
        let scan = started(&ctx, "localhost:3000");
        fires(&ctx, "ssti", "http://localhost:4000/render?text=1");
        let report = report(&ctx, &scan);
        rever_scope::scope::clear_scope();
        assert!(report.contains("### Not seen again (1)"), "{report}");
        assert!(report.contains("ssti (GET /render)"), "{report}");
        assert!(!report.contains("sqli"), "{report}");
        // It is still in the store, for a scan of its own port.
        assert_eq!(list_findings(&ctx).len(), 2);
    }

    #[test]
    fn a_repaired_weakness_is_not_seen_again_and_no_line_is_there_twice() {
        let dir = Scratch::new("repaired");
        let ctx = context(&dir);
        started(&ctx, "localhost:3000");
        fires(&ctx, "sqli", "http://localhost:3000/search?q=1");
        fires(&ctx, "cors", "http://localhost:3000/api/me");
        let scan = started(&ctx, "127.0.0.1:3000");
        fires(&ctx, "cors", "http://127.0.0.1:3000/api/me");
        fires(&ctx, "ssti", "http://127.0.0.1:3000/render?text=1");
        let report = report(&ctx, &scan);
        let (section, listed) = report.split_once("# Reversing Session Findings").unwrap();
        let lines: Vec<&str> = section.lines().filter(|line| !line.is_empty()).collect();
        assert!(lines[0].starts_with("## Since the scan of 20"), "{section}");
        assert_eq!(
            lines[1..],
            [
                "### New (1)",
                "- **Machine probe fired: ssti (GET /render)** _(high)_ at `/render?text`",
                "### Still there (1)",
                "- **Machine probe fired: cors (GET /api/me)** _(high)_ at `/api/me`",
                "### Not seen again (1)",
                "- **Machine probe fired: sqli (GET /search)** _(high)_ at `/search?q`",
                "_Not seen again does not mean repaired._",
                "_The pages of this scan did not call 1 endpoint of what was not seen again, so \
                 it may not have been checked._",
            ]
        );
        assert!(!listed.contains("sqli"), "{listed}");
        assert!(!section.to_lowercase().contains("fixed"));
    }

    #[test]
    fn a_scan_that_missed_checks_says_that_it_can_miss_a_finding() {
        let dir = Scratch::new("missed");
        let ctx = context(&dir);
        let says = |scan: &ScanRun| {
            let findings = findings(&ctx, scan);
            let section = since_last_scan(&ctx, scan, &findings);
            assert!(section.contains("### Not seen again (1)"), "{section}");
            let missed = section.contains("Not every check ran");
            assert_ne!(
                missed,
                section.contains("does not mean repaired"),
                "{section}"
            );
            missed
        };
        for url in ["http://localhost:3000/a", "https://shop.example.test/a"] {
            fires(&ctx, "sqli", url);
        }
        assert!(!says(&started(&ctx, "localhost:3000")));
        let access = red_team_scan(&ctx, "http://localhost:3000", None, "probe", None);
        assert!(says(&access));
        // A public site: the fence holds the checks back.
        assert!(says(&started(&ctx, "shop.example.test")));
        let mut stopped = started(&ctx, "localhost:3000");
        stopped.stop();
        assert!(says(&stopped));
        // A probe that failed, or a session that was cut off.
        let mut failed = started(&ctx, "localhost:3000");
        failed.missed = 1;
        assert!(says(&failed));
    }

    #[test]
    fn a_scan_of_another_host_of_the_site_is_not_the_last_scan() {
        let dir = Scratch::new("hosts");
        let ctx = context(&dir);
        let scan_at = |now: u64, target: &str| {
            start(&ctx, target, now);
            ScanRun::new(target, 8, "full")
        };
        let since = |scan: &ScanRun| {
            let findings = findings(&ctx, scan);
            since_last_scan(&ctx, scan, &findings)
        };
        fires(&ctx, "sqli", "https://app.example.test/a");
        let api = scan_at(1, "https://api.example.test");
        assert_eq!(since(&api), "");
        fires(&ctx, "cors", "https://api.example.test/b");
        // The newest file is of the other host, the one before it is of this one.
        let app = scan_at(2, "https://www.app.example.test");
        fires(&ctx, "sqli", "https://app.example.test/a");
        fires(&ctx, "cors", "https://api.example.test/b");
        let section = since(&app);
        assert!(section.contains("### Still there (1)"), "{section}");
        assert!(!section.contains("cors"), "{section}");
        assert!(section.contains("other hosts are not compared"));

        // The bare domain is one host of its site, and `www` is the same one.
        fires(&ctx, "ssti", "https://www.example.test/c");
        let bare = scan_at(3, "https://example.test");
        fires(&ctx, "ssti", "https://example.test/c");
        let section = since(&bare);
        assert!(section.contains("### Still there (1)"), "{section}");
        assert!(!section.contains("### Not seen again"), "{section}");
    }

    #[test]
    fn history_keeps_the_newest_five_files() {
        let dir = Scratch::new("newest-five");
        let past = Past::default();
        file(dir.path(), "localhost:30001", &past, 1).unwrap();
        file(dir.path(), "my-shop.test", &past, 1).unwrap();
        file(dir.path(), "shop.test", &past, 1).unwrap();
        // The order of the names is not the order of the times.
        for now in [8, 9, 10, 11, 12, 100, 7] {
            file(dir.path(), "localhost:3000", &past, now).unwrap();
        }
        let times = |site: &str| -> Vec<u64> {
            let files = filed(dir.path(), site);
            files.into_iter().map(|(at, _)| at).collect()
        };
        assert_eq!(times("localhost:3000"), [100, 12, 11, 10, 9]);
        for other in ["localhost:30001", "my-shop.test", "shop.test"] {
            assert_eq!(times(other), [1], "{other}");
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 8);
    }

    #[test]
    fn a_broken_file_leaves_the_one_before_it() {
        let dir = Scratch::new("broken");
        let ctx = context(&dir);
        fires(&ctx, "sqli", "http://localhost:3000/a");
        let scan = started(&ctx, "localhost:3000");
        let broken = folder(&ctx).join(format!("localhost_3000-{}.json", u64::MAX));
        std::fs::write(broken, "[{").unwrap();
        assert!(since_last_scan(&ctx, &scan, &[]).contains("### Not seen again (1)"));
    }

    /// Scans `target`, where the checks `found` fire at their address, and ends on the day
    /// `day` from now, so that the files have an order. The report, and that day.
    fn scans(
        ctx: &ToolContext,
        target: &str,
        day: u64,
        found: &[(&str, &str)],
        stop: bool,
    ) -> (String, String) {
        let mut scan = started(ctx, target);
        for (check, url) in found {
            fires(ctx, check, url);
        }
        if stop {
            scan.stop();
        }
        let report = report(ctx, &scan);
        let at = crate::app::now_ms() + day * 86_400_000;
        end(ctx, &scan, at);
        let day = rever_core::time::to_iso_string(at).unwrap();
        (report, day[..10].to_owned())
    }

    #[test]
    fn a_clean_scan_is_the_one_that_the_next_report_compares_with() {
        let dir = Scratch::new("clean");
        let ctx = context(&dir);
        let sqli = ("sqli", "http://localhost:3000/search?q=1");
        let scan = |day, found: &[_]| scans(&ctx, "localhost:3000", day, found, false);
        scan(1, &[sqli]);
        let (repaired, clean) = scan(2, &[]);
        assert!(repaired.contains("### Not seen again (1)"), "{repaired}");
        // The scan before this one had not seen it either.
        let (again, last) = scan(3, &[]);
        assert!(!again.contains("Since the scan"), "{again}");
        assert_ne!(clean, last);
        let (back, _) = scan(4, &[sqli]);
        let head = format!("## Since the scan of {last} ");
        assert!(back.starts_with(&head), "{back}");
        assert!(back.contains("### New (1)"), "{back}");
        assert!(!back.contains("was stopped"), "{back}");
        // One file for each scan, also after the next one cleared the findings.
        started(&ctx, "localhost:3000");
        assert_eq!(filed(&folder(&ctx), "localhost:3000").len(), 4);
    }

    #[test]
    fn findings_that_the_user_removed_do_not_come_back() {
        let dir = Scratch::new("removed");
        let ctx = context(&dir);
        let site = "http://localhost:3000/search?q=1";
        let scan = |day, found: &[_]| scans(&ctx, site, day, found, false).0;
        scan(1, &[("sqli", site)]);
        clear_findings_for_site(&ctx, site);
        let report = scan(2, &[]);
        assert!(!report.contains("Since the scan"), "{report}");

        // A scan that did not get to its report cleared them, and nobody removed them.
        scan(3, &[("sqli", site)]);
        started(&ctx, site);
        let report = scan(4, &[]);
        assert!(report.contains("### Not seen again (1)"), "{report}");
    }

    /// Removes the finding of the check `check`, as `finding_remove` does.
    fn remove(ctx: &ToolContext, check: &str) {
        let all = list_findings(ctx);
        let row = all.iter().find(|f| f.text("machineCheck") == check);
        let args = json!({ "id": row.expect(check).text("id") });
        let mut registry = rever_tools_api::tool::ToolRegistry::default();
        rever_tools_redteam::findings::register(&mut registry);
        let tool = registry.find("finding_remove").unwrap();
        let answer = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(tool.call(ctx, args));
        assert!(!answer.is_error, "{answer:?}");
    }

    #[test]
    fn a_finding_removed_after_an_unfinished_scan_is_neither_gone_nor_new() {
        let site = "localhost:3000";
        let sqli = ("sqli", "http://localhost:3000/search?q=1");
        let cors = ("cors", "http://localhost:3000/api/me");
        // What the unfinished scan found, and whether the user leaves some of it.
        for found in [&[sqli][..], &[sqli, cors]] {
            for back in [false, true] {
                let dir = Scratch::new("removed-unfinished");
                let ctx = context(&dir);
                scans(&ctx, site, 0, found, false);
                std::thread::sleep(std::time::Duration::from_millis(5));
                started(&ctx, site);
                for (check, url) in found {
                    fires(&ctx, check, url);
                }
                remove(&ctx, "sqli");
                let now = if back { found } else { &found[1..] };
                let (report, _) = scans(&ctx, site, 1, now, false);
                assert!(!report.contains("### Not seen again"), "{report}");
                assert!(!report.contains("### New"), "{report}");
                let still = format!("### Still there ({})", now.len());
                assert_eq!(report.contains(&still), !now.is_empty(), "{report}");
                // The record goes with the findings, and the scan after that needs none.
                assert!(removed_findings(&ctx, "http://localhost:3000/").is_empty());
                let (after, _) = scans(&ctx, site, 2, now, false);
                assert!(!after.contains("### New"), "{after}");
                assert!(!after.contains("### Not seen again"), "{after}");
            }
        }
    }

    #[test]
    fn a_removed_finding_is_known_by_another_id_of_the_same_kind() {
        let dir = Scratch::new("removed-id");
        let ctx = context(&dir);
        let site = "localhost:3000";
        let at = |id: &str| format!("http://localhost:3000/posts/{id}");
        scans(
            &ctx,
            site,
            0,
            &[("xss", &at("clx8k2j9f0001qw3h5t7y9z1a"))],
            false,
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
        started(&ctx, site);
        fires(&ctx, "xss", &at("clx9m4n1g0003ab6c8d2e5f7k"));
        remove(&ctx, "xss");
        let (report, _) = scans(&ctx, site, 1, &[], false);
        assert!(!report.contains("### Not seen again"), "{report}");
    }

    #[test]
    fn a_finding_removed_after_a_scan_of_another_host_is_not_gone() {
        let dir = Scratch::new("removed-host");
        let ctx = context(&dir);
        let app = "https://app.example.test";
        let sqli = ("sqli", "https://app.example.test/search?q=1");
        let cors = ("cors", "https://api.example.test/b");
        scans(&ctx, app, 1, &[sqli], false);
        scans(&ctx, "https://api.example.test", 2, &[cors], false);
        // This one does not get to its report.
        started(&ctx, app);
        fires(&ctx, sqli.0, sqli.1);
        remove(&ctx, "sqli");
        let (report, _) = scans(&ctx, app, 3, &[], false);
        assert!(!report.contains("### Not seen again"), "{report}");
    }

    #[test]
    fn a_removed_finding_of_the_scan_itself_is_new_in_the_next_one() {
        let dir = Scratch::new("taken-back");
        let ctx = context(&dir);
        let site = "localhost:3000";
        let sqli = ("sqli", "http://localhost:3000/search?q=1");
        let scan = started(&ctx, site);
        fires(&ctx, sqli.0, sqli.1);
        remove(&ctx, "sqli");
        end(&ctx, &scan, crate::app::now_ms());
        std::thread::sleep(std::time::Duration::from_millis(5));
        let (report, _) = scans(&ctx, site, 1, &[sqli], false);
        assert!(report.contains("### New (1)"), "{report}");
    }

    #[test]
    fn what_was_removed_after_a_scan_is_in_no_list_of_its_section() {
        let dir = Scratch::new("removed-after");
        let ctx = context(&dir);
        let site = "localhost:3000";
        for check in ["sqli", "cors"] {
            fires(&ctx, check, &format!("http://{site}/{check}"));
        }
        let scan = started(&ctx, site);
        for check in ["cors", "ssti", "xss"] {
            fires(&ctx, check, &format!("http://{site}/{check}"));
        }
        let section = since_last_scan(&ctx, &scan, &findings(&ctx, &scan));
        end(&ctx, &scan, scan.started_ms + 1);
        assert!(section.contains("### New (2)"), "{section}");
        assert!(section.contains("### Still there (1)"), "{section}");
        remove(&ctx, "ssti");
        remove(&ctx, "cors");
        let section = since_without_removed(&ctx, &scan, &findings(&ctx, &scan));
        assert!(section.contains("### New (1)"), "{section}");
        assert!(section.contains("### Not seen again (1)"), "{section}");
        for gone in ["cors", "ssti", "### Still there"] {
            assert!(!section.contains(gone), "{section}");
        }
    }

    #[test]
    fn a_removed_finding_hides_no_other_one() {
        let dir = Scratch::new("removed-other");
        let ctx = context(&dir);
        let site = "localhost:3000";
        let sqli = ("sqli", "http://localhost:3000/search?q=1");
        let cors = ("cors", "http://localhost:3000/api/me");
        scans(&ctx, site, 0, &[sqli, cors], false);
        std::thread::sleep(std::time::Duration::from_millis(5));
        started(&ctx, site);
        fires(&ctx, sqli.0, sqli.1);
        remove(&ctx, "sqli");
        // CORS was repaired, and nobody removed it.
        let (report, _) = scans(&ctx, site, 1, &[], false);
        assert!(report.contains("### Not seen again (1)"), "{report}");
        assert!(report.contains("fired: cors"), "{report}");
        assert!(!report.contains("fired: sqli"), "{report}");
    }

    #[test]
    fn a_report_says_that_the_scan_before_was_stopped() {
        let dir = Scratch::new("stopped");
        let ctx = context(&dir);
        let cors = ("cors", "http://localhost:3000/api/me");
        let sqli = ("sqli", "http://localhost:3000/search?q=1");
        let scan = |day, found: &[_], stop| scans(&ctx, "localhost:3000", day, found, stop).0;
        scan(1, &[cors, sqli], false);
        assert!(!scan(2, &[cors], true).contains("was stopped"));
        let report = scan(3, &[cors, sqli], false);
        assert!(report.contains("### New (1)"), "{report}");
        assert!(
            report.contains("_The earlier scan was stopped before its end"),
            "{report}"
        );
        assert!(!scan(4, &[cors, sqli], false).contains("was stopped"));
    }

    #[test]
    fn a_report_says_that_the_scan_before_did_not_get_to_its_end() {
        let dir = Scratch::new("unfinished");
        let ctx = context(&dir);
        let site = "localhost:3000";
        let cors = ("cors", "http://localhost:3000/api/me");
        let sqli = ("sqli", "http://localhost:3000/search?q=1");
        scans(&ctx, site, 0, &[cors, sqli], false);
        // The app quits in the next scan, which found one of the two again.
        std::thread::sleep(std::time::Duration::from_millis(5));
        started(&ctx, site);
        fires(&ctx, cors.0, cors.1);
        let (report, _) = scans(&ctx, site, 1, &[cors, sqli], false);
        assert!(report.contains("### New (1)"), "{report}");
        assert!(
            report.contains("_The earlier scan was stopped before its end"),
            "{report}"
        );
    }

    #[test]
    fn a_scan_of_another_host_is_skipped_also_when_it_found_something_here() {
        let dir = Scratch::new("skipped");
        let ctx = context(&dir);
        let on_api = [("cors", "https://api.example.test/b")];
        let other = [("ssti", "https://api.example.test/c?text=1")];
        let scan = |day, host: &str, found: &[_]| scans(&ctx, host, day, found, false).0;
        scan(1, "https://api.example.test", &on_api);
        scan(2, "https://app.example.test", &other);
        let report = scan(3, "https://api.example.test", &on_api);
        assert!(report.contains("### Still there (1)"), "{report}");
        assert!(!report.contains("ssti"), "{report}");
    }

    #[test]
    fn a_report_counts_the_endpoints_that_no_page_of_the_scan_called() {
        let dir = Scratch::new("not-called");
        let ctx = context(&dir);
        started(&ctx, "localhost:3000");
        let host = "http://localhost:3000";
        for (check, path) in [
            ("sqli", "/search?q=1"),
            ("ssti", "/search?q=1"),
            ("lfi", "/files/12"),
            ("xss", "/posts/clx8k2j9f0001qw3h5t7y9z1a"),
            ("race", "/coupon"),
            ("idor", "/me"),
            // The sweep asks for this path in each scan, and the headers are of each page.
            ("exposure", "/.env"),
            ("headers", "/login"),
        ] {
            fires(&ctx, check, &format!("{host}{path}"));
        }
        let mut scan = started(&ctx, "localhost:3000");
        let call = |path: &str, resource: &str, at: u64| rever_core::traffic::RequestPatch {
            request_id: path.to_owned(),
            url: Some(format!("http://127.0.0.1:3000{path}")),
            method: Some("GET".to_owned()),
            resource_type: Some(resource.to_owned()),
            started_at: Some(at),
            ..Default::default()
        };
        let says = |scan: &ScanRun| {
            let section = since_last_scan(&ctx, scan, &findings(&ctx, scan));
            let line = section.lines().find(|line| line.contains("did not call"));
            let count = line.and_then(|line| line.split("not call ").nth(1)?.split(' ').next());
            count.map(str::to_owned)
        };
        let now = scan.started_ms;
        // The user opened it before this scan.
        ctx.traffic
            .lock()
            .unwrap()
            .upsert(call("/coupon", "Document", now - 1), now);
        assert_eq!(says(&scan).as_deref(), Some("5"));
        // A call for another id, and one that is no longer in the store but in the map.
        ctx.traffic
            .lock()
            .unwrap()
            .upsert(call("/files/7", "Fetch", now), now);
        scan.capture.lock().unwrap().map.observe(
            &rever_core::traffic::StoredRequest {
                request_id: "map".to_owned(),
                method: "GET".to_owned(),
                url: format!("{host}/posts/clx9m4n1g0003ab6c8d2e5f7k"),
                resource_type: "Fetch".to_owned(),
                ..Default::default()
            },
            &mut Vec::new(),
        );
        assert_eq!(says(&scan).as_deref(), Some("3"));
        // A page of the scan, and another finding at the endpoint.
        scan.tabs.push(crate::scan::ScanTab {
            url: format!("{host}/search?q=2"),
            status: crate::scan::TabStatus::Opening,
            findings: 0,
        });
        fires(&ctx, "ssrf", &format!("{host}/me"));
        assert_eq!(says(&scan).as_deref(), Some("1"));
        ctx.traffic
            .lock()
            .unwrap()
            .upsert(call("/coupon", "Document", now), now);
        assert_eq!(says(&scan), None);
    }

    #[test]
    fn a_file_without_the_marks_still_loads() {
        let dir = Scratch::new("no-marks");
        let ctx = context(&dir);
        fires(&ctx, "sqli", "http://localhost:3000/a");
        let rows = list_findings(&ctx);
        started(&ctx, "localhost:3000");
        let newest = |content: Value| {
            let path = folder(&ctx).join(format!("localhost_3000-{}.json", u64::MAX));
            std::fs::write(path, content.to_string()).unwrap();
            since_last_scan(&ctx, &ScanRun::new("http://localhost:3000", 8, "full"), &[])
        };
        for content in [json!(rows), json!({ "findings": rows })] {
            let section = newest(content);
            assert!(section.contains("### Not seen again (1)"), "{section}");
        }
        // The scan before opened more pages than this one, which opened none.
        let missed = |pages: u32| {
            let content = json!({ "host": "localhost:3000", "pages": pages, "findings": rows });
            newest(content).contains("Not every check ran")
        };
        assert_eq!((missed(0), missed(5)), (false, true));
        // It was the file that was read, and not the one before it.
        let empty = json!({ "host": "localhost:3000", "findings": [] });
        assert_eq!(newest(empty), "");
    }

    /// A stored finding: its title, its tags, its address and what a machine check adds.
    fn row(title: &str, tags: &str, url: &str, more: Value) -> Finding {
        let mut fields = json!({
            "id": title, "title": title, "body": "", "category": "vuln", "severity": "medium",
            "status": "candidate", "evidenceIds": [], "createdAt": 1,
            "tags": tags.split_whitespace().collect::<Vec<_>>(),
            "url": url, "origin": "localhost:3000",
        });
        let fields = fields.as_object_mut().unwrap();
        fields.extend(more.as_object().cloned().unwrap_or_default());
        Finding(std::mem::take(fields))
    }

    #[test]
    fn compare_tells_new_still_there_and_not_seen_again_apart() {
        let site = "http://localhost:3000";
        let check = |title: &str, check: &str, endpoint: &str, more: Value| {
            let mut fields = json!({ "machineCheck": check, "machineEndpoint": endpoint });
            if let Some(more) = more.as_object() {
                fields.as_object_mut().unwrap().extend(more.clone());
            }
            let path = endpoint.split_once(' ').unwrap().1;
            row(title, check, &format!("{site}{path}"), fields)
        };
        let sqli = |state: &str| {
            let title = format!("Machine probe {state}: sqli (GET /search)");
            check(&title, "sqli", "GET /search", Value::Null)
        };
        let param = |name: &str| {
            let title = format!("Machine probe fired: sqli (GET /search), {name}");
            check(&title, "sqli", "GET /search", json!({ "param": name }))
        };
        let model = |title: &str, tags: &str, path: &str| {
            row(title, tags, &format!("{site}{path}"), Value::Null)
        };
        let token = |path: &str, claims: &str| {
            let title = format!("Machine probe fired: jwt (GET {path})");
            // As `rever_analysis::token_decode::token_kind` writes it.
            let kind = format!("alg=HS256 typ=JWT iss=- claims={claims}");
            let more = json!({ "machineCheck": "jwt", "tokenKind": kind });
            row(&title, "jwt", &format!("{site}{path}"), more)
        };
        let signed = |alg: &str, path: &str, issue: &str| {
            let kind = format!("alg={alg} typ=JWT iss=- claims=sub");
            let more = json!({ "machineCheck": "jwt", "tokenKind": kind });
            let title = format!("{alg}: {issue}");
            row(&title, issue, &format!("{site}{path}"), more)
        };
        let filed = |title: &str, severity: &str| {
            let more = json!({ "category": "endpoint", "severity": severity });
            row(title, "lfi", &format!("{site}/files"), more)
        };
        let cors_at = |path: &str, answer: &str| {
            let title = format!("Machine probe fired: cors (GET {path})");
            let body = format!("Target: GET {site}{path} {answer}");
            check(
                &title,
                "cors",
                &format!("GET {path}"),
                json!({ "body": body }),
            )
        };
        let cors = || {
            check(
                "Machine probe fired: cors (GET /api/me)",
                "cors",
                "GET /api/me",
                Value::Null,
            )
        };
        let machine = |name: &str, endpoint: &str| {
            let title = format!("Machine probe fired: {name} ({endpoint})");
            check(&title, name, endpoint, Value::Null)
        };
        let note = |title: &str| {
            let more = json!({ "category": "endpoint", "severity": "info" });
            row(title, "inventory", &format!("{site}/api/me"), more)
        };
        /// A name, the findings of both scans, and the titles that are new, still there and
        /// not seen again.
        type Case = (
            &'static str,
            Vec<Finding>,
            Vec<Finding>,
            [&'static [&'static str]; 3],
        );
        let cases: [Case; 34] = [
            (
                "the same finding",
                vec![sqli("fired")],
                vec![sqli("fired")],
                [&[], &["Machine probe fired: sqli (GET /search)"], &[]],
            ),
            (
                "another title for the same check and address",
                vec![sqli("candidate")],
                vec![sqli("confirmed")],
                [&[], &["Machine probe confirmed: sqli (GET /search)"], &[]],
            ),
            (
                "two parameters at one address, one repaired",
                vec![param("q"), param("sort")],
                vec![param("sort")],
                [
                    &[],
                    &["Machine probe fired: sqli (GET /search), sort"],
                    &["Machine probe fired: sqli (GET /search), q"],
                ],
            ),
            (
                "a new one",
                vec![cors()],
                vec![cors(), sqli("fired")],
                [
                    &["Machine probe fired: sqli (GET /search)"],
                    &["Machine probe fired: cors (GET /api/me)"],
                    &[],
                ],
            ),
            (
                "one that is gone",
                vec![cors(), sqli("fired")],
                vec![cors()],
                [
                    &[],
                    &["Machine probe fired: cors (GET /api/me)"],
                    &["Machine probe fired: sqli (GET /search)"],
                ],
            ),
            (
                "a session words the same weakness in another way",
                vec![model(
                    "GET /search?q=: SQL injection reads the users table",
                    "sqli",
                    "/search?q=1",
                )],
                vec![model(
                    "GET /search?q=: SQLi by UNION",
                    "sql-injection rce",
                    "/search?q=2",
                )],
                [&[], &["GET /search?q=: SQLi by UNION"], &[]],
            ),
            (
                "no endpoint in the title: the address and the tags count",
                vec![model("No CSP", "misconfig headers", "/?a=1")],
                vec![model("The CSP is missing", "headers misconfig", "/?a=2")],
                [&[], &["The CSP is missing"], &[]],
            ),
            (
                "no tags: the title counts",
                vec![model("Debug page", "", "/debug")],
                vec![model("Open console", "", "/debug")],
                [&["Open console"], &[], &["Debug page"]],
            ),
            (
                "two that only their titles tell apart, one repaired",
                vec![
                    model("Debug page", "misconfig", "/"),
                    model("Old server version", "misconfig", "/"),
                ],
                vec![model("Old server version", "misconfig", "/")],
                [&[], &["Old server version"], &["Debug page"]],
            ),
            (
                "another parameter of the same endpoint",
                vec![param("q")],
                vec![param("sort")],
                [
                    &["Machine probe fired: sqli (GET /search), sort"],
                    &[],
                    &["Machine probe fired: sqli (GET /search), q"],
                ],
            ),
            (
                "a token that another call carries",
                vec![token("/a", "email,sub")],
                vec![token("/b", "email,sub")],
                [&[], &["Machine probe fired: jwt (GET /b)"], &[]],
            ),
            (
                "a token that got an expiry",
                vec![token("/a", "email,sub")],
                vec![token("/a", "email,exp,sub")],
                [&[], &["Machine probe fired: jwt (GET /a)"], &[]],
            ),
            (
                "one of two kinds of token is gone",
                vec![token("/a", "email,sub"), token("/b", "sub,use")],
                vec![token("/b", "sub,use")],
                [
                    &[],
                    &["Machine probe fired: jwt (GET /b)"],
                    &["Machine probe fired: jwt (GET /a)"],
                ],
            ),
            (
                "one line for a host, which names another endpoint each time",
                vec![
                    cors_at("/api/me", "with a long answer"),
                    cors_at("/api/you", ""),
                ],
                vec![
                    cors_at("/api/me", ""),
                    cors_at("/api/you", "with a long answer"),
                ],
                [&[], &["Machine probe fired: cors (GET /api/you)"], &[]],
            ),
            (
                "the headers of the server, read from another page",
                vec![model(
                    "GET /login: missing security headers",
                    "misconfig",
                    "/login",
                )],
                vec![model("GET /account: no CSP", "headers", "/account")],
                [&[], &["GET /account: no CSP"], &[]],
            ),
            (
                "no kind and no address, and another title",
                vec![row(
                    "GET /admin: Panel for everybody",
                    "panel",
                    "",
                    Value::Null,
                )],
                vec![row(
                    "GET /admin: The panel is open",
                    "panel",
                    "",
                    Value::Null,
                )],
                [&[], &["GET /admin: The panel is open"], &[]],
            ),
            (
                "a kind that leaves open what it is about, in other words",
                vec![model("POST /login: no rate limit", "rate-limit", "/login")],
                vec![model(
                    "POST /login: rate limit missing",
                    "rate-limit",
                    "/login",
                )],
                [&[], &["POST /login: rate limit missing"], &[]],
            ),
            (
                "a note that is a weakness now",
                vec![row(
                    "Open console",
                    "console",
                    "",
                    json!({ "severity": "info" }),
                )],
                vec![row("Open console", "console", "", Value::Null)],
                [&[], &["Open console"], &[]],
            ),
            (
                "the headers of the server, named in Korean",
                vec![model("GET /: 보안 헤더 없음", "headers", "/")],
                vec![model(
                    "GET /login: CSP 헤더 누락",
                    "security-headers",
                    "/login",
                )],
                [&[], &["GET /login: CSP 헤더 누락"], &[]],
            ),
            (
                "CORS of the host, read from another endpoint",
                vec![cors_at("/api/me", "")],
                vec![cors_at("/api/you", "")],
                [&[], &["Machine probe fired: cors (GET /api/you)"], &[]],
            ),
            (
                "CORS that a session named at another endpoint",
                vec![model("GET /api/me: CORS for any origin", "cors", "/api/me")],
                vec![model("GET /api/you: CORS is open", "cors", "/api/you")],
                [&[], &["GET /api/you: CORS is open"], &[]],
            ),
            (
                "no rate limit, in other words and with another tag",
                vec![model(
                    "POST /login: 로그인 시도 제한 없음",
                    "rate_limit",
                    "/login",
                )],
                vec![model(
                    "POST /login: 무차별 대입 방어 없음",
                    "brute-force",
                    "/login",
                )],
                [&[], &["POST /login: 무차별 대입 방어 없음"], &[]],
            ),
            (
                "two lines about one weakness, and one of them the next time",
                vec![
                    model("POST /login: rate limit 없음", "rate_limit", "/login"),
                    model(
                        "POST /login: 로그인 시도 횟수 제한 없음",
                        "rate_limit",
                        "/login",
                    ),
                ],
                vec![model(
                    "POST /login: rate limit 없음",
                    "rate_limit",
                    "/login",
                )],
                [&[], &["POST /login: rate limit 없음"], &[]],
            ),
            (
                "one parameter, and then two",
                vec![param("q")],
                vec![param("q&sort")],
                [
                    &[],
                    &["Machine probe fired: sqli (GET /search), q&sort"],
                    &[],
                ],
            ),
            (
                "a session says more about what the machine found",
                vec![
                    machine("race", "POST /coupon"),
                    model("POST /coupon: 쿠폰 중복 사용", "race", "/coupon"),
                ],
                vec![machine("race", "POST /coupon")],
                [&[], &["Machine probe fired: race (POST /coupon)"], &[]],
            ),
            (
                "a stored XSS that only the machine found the next time",
                vec![model("POST /posts: stored XSS in title", "xss", "/posts")],
                vec![machine("xss", "POST /posts")],
                [&[], &["Machine probe fired: xss (POST /posts)"], &[]],
            ),
            (
                "the check of the machine is no known kind, and a session names it",
                vec![
                    machine("graphql", "POST /graphql"),
                    model("POST /graphql: 인트로스펙션 노출", "graphql", "/graphql"),
                ],
                vec![machine("graphql", "POST /graphql")],
                [&[], &["Machine probe fired: graphql (POST /graphql)"], &[]],
            ),
            (
                "inventory is no weakness",
                vec![note("GET /api/me"), cors()],
                vec![note("GET /api/you"), cors()],
                [&[], &["Machine probe fired: cors (GET /api/me)"], &[]],
            ),
            (
                "a weakness that the new scan filed in the inventory",
                vec![model("GET /files: path traversal", "lfi", "/files")],
                vec![filed("GET /files: LFI", "medium")],
                [&[], &["GET /files: LFI"], &[]],
            ),
            (
                "a note in the inventory that can say the opposite",
                vec![model("GET /files: path traversal", "lfi", "/files")],
                vec![filed("GET /files: LFI", "info")],
                [&[], &[], &["GET /files: path traversal"]],
            ),
            (
                "a weakness in the inventory is no line of its own",
                vec![filed("GET /files: LFI", "medium"), cors()],
                vec![filed("GET /files: LFI", "medium"), cors()],
                [&[], &["Machine probe fired: cors (GET /api/me)"], &[]],
            ),
            (
                "a token with another algorithm and the same weak secret",
                vec![signed("HS256", "/a", "jwt_weak_secret")],
                vec![signed("HS512", "/b", "jwt_weak_secret")],
                [&[], &["HS512: jwt_weak_secret"], &[]],
            ),
            (
                "a token with another algorithm and another issue",
                vec![signed("HS256", "/a", "jwt_weak_secret")],
                vec![signed("HS512", "/b", "jwt_exp_missing")],
                [
                    &["HS512: jwt_exp_missing"],
                    &[],
                    &["HS256: jwt_weak_secret"],
                ],
            ),
            (
                "a token with another algorithm and a graver issue",
                vec![signed("HS256", "/a", "jwt_exp_missing")],
                vec![signed("HS512", "/b", "jwt_exp_missing jwt_weak_secret")],
                [
                    &["HS512: jwt_exp_missing jwt_weak_secret"],
                    &[],
                    &["HS256: jwt_exp_missing"],
                ],
            ),
        ];
        for (name, old, new, expected) in cases {
            let changes = compare(&old, &[], &new);
            let found = [&changes.new, &changes.still, &changes.not_seen].map(|group| {
                let titles = group.iter().map(|f| f.title.as_str());
                titles.collect::<Vec<_>>()
            });
            assert_eq!(found, expected.map(<[_]>::to_vec), "{name}");
        }
    }

    #[test]
    fn a_line_says_when_it_can_be_a_finding_in_other_words() {
        let at = |title: &str, tags: &str, path: &str| {
            let url = format!("http://localhost:3000{path}");
            row(title, tags, &url, Value::Null)
        };
        let old = [
            at("GET /.env: 환경 파일 노출", "secret", "/.env"),
            at("GET /search: SQL injection", "sqli", "/search?q=1"),
        ];
        let new = [
            at("GET /.env: 민감 파일 노출", "exposure", "/.env"),
            at("GET /search: XSS", "xss", "/search?q=1"),
        ];
        let section = render(&compare(&old, &[], &new), 0, false, false, 0).unwrap();
        let (_, not_seen) = section.split_once("### Not seen again (2)").unwrap();
        let mut lines: Vec<&str> = not_seen.lines().filter(|l| l.starts_with("- ")).collect();
        lines.sort_unstable();
        assert_eq!(
            lines,
            [
                "- **GET /.env: 환경 파일 노출** _(medium)_ at `/.env` \
                 (can be one of the others at this address)",
                "- **GET /search: SQL injection** _(medium)_ at `/search?q`",
            ]
        );
    }

    #[test]
    fn an_id_that_a_library_made_up_is_no_other_address() {
        let found = |id: &str| {
            let url = format!("http://localhost:3000/posts/{id}");
            let title = format!("Stored XSS (GET /posts/{id})");
            let rows = [row(&title, "xss", &url, Value::Null)];
            of_host(&rows, "localhost:3000", "localhost:3000")
        };
        for (old, new) in [
            ("clx8k2j9f0001qw3h5t7y9z1a", "clx9m4n1g0003ab6c8d2e5f7k"),
            ("tz4a98xxat96iws9zmbrgj3a", "pfh0haxfpzowht3oi213cqos"),
            ("01ARZ3NDEKTSV4RRFFQ69G5FAV", "01BX5ZZKBKACTAV9WEVGEMMVRZ"),
            ("V1StGXR8_Z5jdHi6B-myT", "3kTMd7xQ0_pLz9aVbNc-w"),
        ] {
            let changes = compare(&found(old), &[], &found(new));
            let lines = [&changes.new, &changes.still, &changes.not_seen].map(Vec::len);
            assert_eq!(lines, [0, 1, 0], "{old}");
        }
        // The name of a user, of a product or of an article can be another one.
        for (old, new) in [
            ("kim-cheolsu", "lee-younghee"),
            ("iphone15promax256gbblack", "iphone16promax512gbwhite"),
            ("Sprint-1-Week-2-Day-3", "Sprint-1-Week-2-Day-4"),
            (
                "10-ways-to-learn-rust-in-2026",
                "12-ways-to-learn-rust-in-2027",
            ),
        ] {
            let changes = compare(&found(old), &[], &found(new));
            let lines = [&changes.new, &changes.still, &changes.not_seen].map(Vec::len);
            assert_eq!(lines, [1, 0, 1], "{old}");
        }
    }

    #[test]
    fn the_account_of_a_scan_and_a_short_address_hide_no_finding() {
        let found = |user: &str, orders: &str| {
            let user = format!("http://localhost:3000/api/users/{user}");
            let rows = [
                row("Profile is open", "", &user, Value::Null),
                row("Order list is open", "", orders, Value::Null),
            ];
            of_host(&rows, "localhost:3000", "localhost:3000")
        };
        let old = found("rever_1a2b", "http://localhost:3000/api/orders");
        let changes = compare(&old, &[], &found("rever_9c8d", "api/orders"));
        assert_eq!(changes.still.len(), 2);
        assert!(changes.not_seen.is_empty());
    }
}
