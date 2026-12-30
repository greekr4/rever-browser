//! The page a scan starts with when the site answers it with a 401 or a 403: what the log and
//! the reports say then. Without that a scan that saw nothing reads like one that found nothing.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use rever_core::sweep::ABSENT_MARKER;
use rever_core::traffic::{Headers, StoredRequest, site_call};
use rever_scope::scope::scope_key;
use rever_tools_api::sent::PageFetch;
use rever_ui_kit::i18n::Lang;
use serde_json::{Value, json};

use super::endpoints::{is_signed_in, json_array, page_key};
use super::{CapturedRequest, LineKind, Phase, ScanPurpose, ScanRun, TabStatus};

/// The addresses that are taken from an answer in place of the start page, at most.
const NAMES: usize = 20;

/// The answer in place of the start page.
struct Refused {
    status: u16,
    /// How the site wants to be signed in to, when the answer names a way.
    scheme: Option<String>,
    /// Whether a cookie or a login header went along.
    signed_in: bool,
    /// The address that said it, behind a redirect when there was one.
    at: String,
    /// The addresses that it names beside its links.
    names: Vec<String>,
}

#[derive(Default)]
pub(super) struct StartPage {
    refused: Option<Refused>,
    /// The pages that the site answered, each with the address that did when the page came up.
    came_up: HashMap<String, Option<String>>,
    /// The pages that have links: they came up, whatever the capture has of them.
    read: HashSet<String>,
    /// The page that the refused one led on to by itself, in the same tab.
    led_to: Option<String>,
    /// The pages that the search for paths got.
    found: HashSet<String>,
    /// The requests that this search sent, by their ids.
    searched: HashSet<String>,
    /// Whether the scan opened those pages.
    followed: bool,
    /// Whether a call of the site got its answer.
    answered: bool,
    /// When the scan had read the page (epoch milliseconds).
    read_ms: Option<u64>,
    /// Whether the log says it.
    told: bool,
}

/// The address that answered, which can be another one behind a redirect.
fn answered_at(row: &StoredRequest) -> &str {
    row.went_to.as_deref().unwrap_or(&row.url)
}

fn refused(row: &StoredRequest) -> Option<Refused> {
    let status = row.status.filter(|status| is_refusal(*status))?;
    // The first word alone: what follows are the site's own words. Of several ways to sign in it
    // is Basic, which a rule for headers can answer.
    let ways = said_in(row, "www-authenticate").unwrap_or_default();
    let mut ways = ways.split(['\n', ',']).map(|way| -> String {
        let of_name = |c: &char| c.is_ascii_alphanumeric() || *c == '-';
        way.trim_start()
            .chars()
            .take_while(of_name)
            .take(20)
            .collect()
    });
    let basic = ways.clone().find(|way| way.eq_ignore_ascii_case("basic"));
    let scheme = basic.or_else(|| ways.next());
    Some(Refused {
        status,
        scheme: scheme.filter(|scheme: &String| !scheme.is_empty()),
        signed_in: is_signed_in(&CapturedRequest::from(row)),
        at: answered_at(row).to_owned(),
        names: names(row),
    })
}

fn without_query(address: &str) -> &str {
    address.split('?').next().unwrap_or(address)
}

/// The page `address` without what a site adds to an address by itself: `https`, `www` and a
/// slash at the end.
fn plain(address: &str) -> String {
    let page = page_key(address);
    let page = page.split_once("://").map_or(&*page, |(_, rest)| rest);
    let page = page.strip_prefix("www.").unwrap_or(page);
    let (path, query) = page.split_once('?').unwrap_or((page, ""));
    format!("{}?{query}", path.trim_end_matches('/'))
}

fn is_refusal(status: u16) -> bool {
    matches!(status, 401 | 403)
}

/// Whether the site gave what `row` asked for, or said that the browser has it already.
fn is_there(row: &StoredRequest) -> bool {
    matches!(row.status, Some(200..300 | 304))
}

/// Whether the answer is a redirect, which is a row of its own.
fn leads_on(row: &StoredRequest) -> bool {
    matches!(row.status, Some(301..=303 | 307 | 308))
}

fn said_in<'a>(row: &'a StoredRequest, header: &str) -> Option<&'a str> {
    value_of(row.response_headers.as_ref(), header)
}

fn value_of<'a>(headers: Option<&'a Headers>, header: &str) -> Option<&'a str> {
    let mut headers = headers.into_iter().flatten();
    let found = headers.find(|(name, _)| name.eq_ignore_ascii_case(header));
    found.map(|(_, value)| value.as_str())
}

/// Where the answer `row` points to, and the addresses in it when it is JSON. The links of a page
/// are read in its tab.
fn names(row: &StoredRequest) -> Vec<String> {
    let body = row.response_body.as_deref();
    let mut open: Vec<Value> = body
        .and_then(|body| serde_json::from_str(body).ok())
        .into_iter()
        .collect();
    let mut said: Vec<String> = Vec::new();
    said.extend(said_in(row, "location").map(str::to_owned));
    let is_address = |text: &str| {
        let begins = ["/", "http://", "https://"];
        begins.iter().any(|begin| text.starts_with(begin)) && !text.contains(char::is_whitespace)
    };
    while let Some(value) = open.pop() {
        match value {
            Value::Array(items) => open.extend(items),
            Value::Object(fields) => open.extend(fields.into_iter().map(|(_, value)| value)),
            Value::String(text) if is_address(&text) => said.push(text),
            _ => {}
        }
    }
    let Ok(from) = url::Url::parse(answered_at(row)) else {
        return Vec::new();
    };
    let whole = said.iter().filter_map(|said| from.join(said).ok());
    whole.take(NAMES).map(String::from).collect()
}

/// Whether the site refused the page that `row` asked for.
pub(super) fn is_refused(row: &CapturedRequest) -> bool {
    row.resource_type == "Document" && row.method == "GET" && row.status.is_some_and(is_refusal)
}

/// `captured` with the refused start page, `page` by its [`page_key`], as a call like any other
/// to the address `at` that said no: that is one to try. What the page answered at other times
/// is left out, so that nothing stands in for the refusal, but for where it led to.
pub(super) fn as_call(captured: &[CapturedRequest], page: &str, at: &str) -> Vec<CapturedRequest> {
    let mut captured = captured.to_vec();
    captured.retain_mut(|row| {
        let is_page = row.resource_type == "Document" && row.method == "GET";
        if !is_page || page_key(&row.url) != page {
            return true;
        }
        if is_refused(row) {
            row.is_call = true;
            at.clone_into(&mut row.url);
        }
        row.is_call || row.moved_to.is_some()
    });
    captured
}

impl ScanRun {
    /// Takes over what the site said to the start page and which pages came up beside it.
    pub(super) fn hear_start(&self, rows: &[&StoredRequest], tabs: &HashSet<u64>) {
        let mut start = self.start.borrow_mut();
        // The session that looks for a sign-in has a tab of its own.
        let signs_in = matches!(self.phase, Phase::Auth | Phase::AltTenant);
        let is_of_scan = |row: &StoredRequest| row.tab_id.is_some_and(|tab| tabs.contains(&tab));
        let pages = rows.iter().filter(|row| {
            row.resource_type == "Document"
                && row.method == "GET"
                && row.started_at >= self.started_ms
                && (signs_in || is_of_scan(row))
        });
        let target = page_key(&self.target);
        // What was asked for after the page was read says nothing about the start: a session can
        // have signed out, or in. An API Scan has none that does, so a page that comes up late
        // came up.
        let read_ms = start.read_ms.unwrap_or(u64::MAX);
        let watches = self.purpose == ScanPurpose::ApiScan;
        let in_time = |row: &StoredRequest| row.started_at <= read_ms || watches && is_there(row);
        // `https` of an address is the site too, as [`Self::site`] has it once the target landed
        // there. To [`rever_scope::scope::same_site`] it is another one, on a port of its own.
        let site = scope_key(&self.target);
        let is_of_site = |row: &StoredRequest| scope_key(answered_at(row)) == site;
        let answers = pages.clone().filter(|row| {
            // A site that has no time says nothing about a sign-in, and no more does another
            // host that a redirect leads to.
            let answered = !matches!(row.status, None | Some(429 | 503));
            answered && in_time(row) && is_of_site(row)
        });
        let answers = answers.filter(|row| page_key(&row.url) == target);
        // The rows come in no order, and a page can sign in again by itself and load anew. Of a
        // redirect and what it leads to in the same millisecond the page is the last one.
        let place = |row: &&&StoredRequest| (row.started_at, !leads_on(row));
        let last = answers.max_by_key(place);
        if let Some(last) = last {
            start.refused = refused(last);
        }
        if start.refused.is_none() {
            return;
        }
        // Until the scan had read the page nobody else used its tab. A frame stays in its page.
        if let Some(last) = last {
            let opened: HashSet<String> = self.opened.iter().map(|page| page_key(page)).collect();
            let own = pages.clone().filter(|row| {
                let later = row.started_at > last.started_at && row.started_at <= read_ms;
                let in_frame = value_of(row.request_headers.as_ref(), "sec-fetch-dest")
                    .is_some_and(|dest| dest != "document");
                later
                    && row.tab_id == last.tab_id
                    && is_of_scan(row)
                    && !in_frame
                    && !opened.contains(&page_key(&row.url))
            });
            if let Some(end) = own.max_by_key(place) {
                let at = page_key(answered_at(end));
                let came_up = is_there(end) && is_of_site(end);
                start.led_to = came_up.then(|| without_query(&at).to_owned());
            }
        }
        for row in pages.filter(|row| row.status.is_some()) {
            let asked = page_key(&row.url);
            let came_up = is_there(row) && is_of_site(row);
            let at = came_up.then(|| match page_key(answered_at(row)) {
                at if at == asked => at,
                // A sign-in that says in its query where to go on is one page.
                at => without_query(&at).to_owned(),
            });
            let known = start.came_up.entry(asked).or_default();
            if at.is_some() {
                *known = at;
            }
        }
        start.answered |= rows.iter().any(|row| {
            is_of_scan(row)
                && row.started_at >= self.started_ms
                && is_there(row)
                && is_of_site(row)
                && site_call(row).is_some()
        });
        // A search asks for an address that no site has first, in a tab that it picks itself.
        let fetched = |row: &StoredRequest| {
            ["Fetch", "XHR"].contains(&row.resource_type.as_str())
                && row.method == "GET"
                && row.started_at >= self.started_ms
        };
        let mut since: HashMap<Option<u64>, u64> = HashMap::new();
        for row in rows.iter().filter(|row| fetched(row)) {
            if row.url.contains(ABSENT_MARKER) {
                let first = since.entry(row.tab_id).or_insert(row.started_at);
                *first = row.started_at.min(*first);
            }
        }
        let is_page = |row: &StoredRequest| {
            let html = row
                .mime_type
                .as_deref()
                .is_some_and(|mime| mime.contains("html"));
            row.status == Some(200) && html && !row.url.contains('?')
        };
        let of_search = |row: &StoredRequest| {
            let since = since.get(&row.tab_id);
            fetched(row) && since.is_some_and(|since| row.started_at >= *since)
        };
        for row in rows.iter().filter(|row| of_search(row)) {
            start.searched.insert(row.request_id.clone());
            if is_page(row) {
                start.found.insert(row.url.clone());
            }
        }
    }

    /// The refused start page by its [`page_key`] and the address that said no, when that is the
    /// page itself.
    pub(super) fn refused_start(&self) -> Option<(String, String)> {
        let start = self.start.borrow();
        let at = &start.refused.as_ref()?.at;
        (plain(at) == plain(&self.target)).then(|| (page_key(&self.target), at.clone()))
    }

    /// The requests that the search for paths sent, by their ids.
    pub(super) fn searched(&mut self) -> HashSet<String> {
        std::mem::take(&mut self.start.get_mut().searched)
    }

    /// Keeps out of what the scan reads what a search for paths had a page send before it: of
    /// `rows`, the GET that each of `fetches` sent, by its address and begun while it ran. When
    /// more than one fits, a page called that address too, and they all stay.
    pub(crate) fn leave_out_searches(
        &mut self,
        rows: &[Arc<StoredRequest>],
        fetches: &[PageFetch],
    ) {
        let address = |url: &str| {
            let mut url = url::Url::parse(url).ok()?;
            url.set_fragment(None);
            Some(url)
        };
        let mut searched = HashSet::new();
        for fetch in fetches {
            let Some(asked) = address(&fetch.url) else {
                continue;
            };
            let mut fits = rows.iter().filter(|row| {
                (fetch.from..=fetch.until).contains(&row.started_at)
                    && ["Fetch", "XHR"].contains(&row.resource_type.as_str())
                    && row.method == "GET"
                    && address(&row.url).as_ref() == Some(&asked)
            });
            if let (Some(row), None) = (fits.next(), fits.next()) {
                searched.insert(row.request_id.clone());
            }
        }
        self.searched_before = Arc::new(searched);
    }

    /// The links `text` of `page` with the addresses that the refusal of the start page names.
    pub(super) fn with_start_names<'t>(&self, page: &str, text: &'t str) -> Cow<'t, str> {
        let start = self.start.borrow();
        let refused = start.refused.as_ref().filter(|_| page == self.target);
        let Some(refused) = refused.filter(|refused| !refused.names.is_empty()) else {
            return text.into();
        };
        let mut links = json_array(text).unwrap_or_default();
        links.extend(refused.names.iter().map(|name| json!(name)));
        Value::Array(links).to_string().into()
    }

    /// Remembers that `page` came up when its links `text` name something. The capture has nothing
    /// of a page that the cache of the browser answered.
    pub(super) fn note_links(&self, page: &str, text: &str) {
        if json_array(text).is_some_and(|links| !links.is_empty()) {
            self.start.borrow_mut().read.insert(page_key(page));
        }
    }

    /// The pages that the search for paths got, as [`super::parse_links`] reads them: once, and
    /// none of a site that has a page for every address.
    pub(super) fn take_found_pages(&mut self) -> String {
        let start = self.start.get_mut();
        let mut found: Vec<String> = std::mem::take(&mut start.found).into_iter().collect();
        let for_all = found.iter().any(|page| page.contains(ABSENT_MARKER));
        if std::mem::replace(&mut start.followed, true) || for_all {
            found.clear();
        }
        found.sort();
        json!(found).to_string()
    }

    /// Whether the scan went on with those pages.
    pub(super) fn followed_found_pages(&self) -> bool {
        self.start.borrow().followed
    }

    /// Whether the start page is still to be read.
    fn start_is_open(&self) -> bool {
        match self.phase {
            Phase::Auth | Phase::AltTenant | Phase::Discovery | Phase::ApiDiscover => true,
            Phase::Workers => self.by_calls() && self.book.looked == 0,
            _ => false,
        }
    }

    /// Whether the site refused the start page.
    pub(super) fn start_was_refused(&self) -> bool {
        self.start.borrow().refused.is_some()
    }

    /// Says once in the log that the site refused the start page.
    pub(super) fn note_start(&mut self) {
        if self.start_is_open() {
            return;
        }
        let start = self.start.get_mut();
        start.read_ms.get_or_insert_with(crate::app::now_ms);
        if start.told {
            return;
        }
        let Some(said) = self.start_says(Lang::En, None) else {
            return;
        };
        let ends = self.stop || self.phase == Phase::Report;
        let line = match ends {
            true => said,
            false => format!("{said} This scan goes on with what it can reach."),
        };
        self.start.get_mut().told = true;
        self.trace(&line);
        self.log(LineKind::Phase, line, None);
    }

    /// The same for the reports, with how much the scan saw all the same.
    pub(crate) fn start_note(&self, lang: Lang) -> Option<String> {
        let start = self.start.borrow();
        let target = page_key(&self.target);
        let mut others: HashSet<String> = HashSet::new();
        // Whether a page was open that nothing is known of: the cache can have answered it.
        let mut unsure = false;
        let was_open = |page: &String| {
            let mut tiles = self.tabs.iter().filter(|tile| tile.url == *page);
            tiles.any(|tile| matches!(tile.status, TabStatus::Inspecting | TabStatus::Done))
        };
        for page in &self.opened {
            let key = page_key(page);
            // The route of a script is no address of its own to the site.
            let of_route = || start.came_up.get(key.split('#').next()?);
            match start.came_up.get(&key).or_else(of_route) {
                Some(at) => others.extend(at.clone()),
                None if start.read.contains(&key) => others.extend([key]),
                None => unsure |= key != target && was_open(page),
            }
        }
        others.remove(&target);
        if let Some(page) = &start.led_to {
            // With and without where to go on it is one page.
            others.remove(page);
            if !others.iter().any(|other| without_query(other) == page) {
                others.insert(page.clone());
            }
        }
        // Then no number is right.
        let known = !others.is_empty() || !unsure;
        self.start_says(lang, known.then_some(others.len()))
    }

    fn start_says(&self, lang: Lang, others: Option<usize>) -> Option<String> {
        let start = self.start.borrow();
        let refused = start.refused.as_ref()?;
        let asks = refused.status == 401;
        let scheme = refused.scheme.as_deref().unwrap_or_default();
        let answer = match scheme {
            "" => format!("HTTP {}", refused.status),
            _ => format!("HTTP {}, {scheme}", refused.status),
        };
        let said = lang.t(match asks {
            true => "scan.start.asked",
            false => "scan.start.refused",
        });
        let others = others.map(|others| match others {
            0 if !start.answered && self.findings == 0 => lang.t("scan.start.noPages").to_owned(),
            _ => lang
                .t("scan.start.pages")
                .replace("{n}", &others.to_string()),
        });
        let ended = (asks && refused.signed_in).then(|| lang.t("scan.start.ended"));
        // What a browser asks for in a window of its own, which Rever does not have.
        let advice = lang.t(match (asks, scheme.to_ascii_lowercase().as_str()) {
            (true, "basic") => "scan.start.basic",
            (true, "digest" | "ntlm" | "negotiate") => "scan.start.unsupported",
            (true, _) => "scan.start.signIn",
            (false, _) => "scan.start.ifSignIn",
        });
        let advice = advice.replace("{scheme}", scheme);
        let said = [said.replace("{answer}", &answer)].into_iter();
        let said = said.chain(others).chain(ended.map(str::to_owned));
        let said: Vec<String> = said.chain([advice]).collect();
        Some(said.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::live_turn;
    use crate::scan::named::Site;

    const LAB: &str = "http://127.0.0.1:8099/";
    const TAB: u64 = 7;

    fn red_team() -> ScanRun {
        let mut scan = ScanRun::new(LAB, 4, "full");
        scan.read_site_with(Site::default);
        scan
    }

    fn page(path: &str, status: u16) -> StoredRequest {
        StoredRequest {
            method: "GET".to_owned(),
            url: format!("{LAB}{path}"),
            resource_type: "Document".to_owned(),
            status: Some(status),
            started_at: crate::app::now_ms() + 1,
            tab_id: Some(TAB),
            ..StoredRequest::default()
        }
    }

    /// The start page asks for a sign-in in the way `scheme`.
    fn asks(scheme: &str) -> StoredRequest {
        StoredRequest {
            response_headers: Some([("WWW-Authenticate".to_owned(), scheme.to_owned())].into()),
            ..page("", 401)
        }
    }

    fn hear(scan: &ScanRun, rows: &[StoredRequest]) {
        let rows: Vec<&StoredRequest> = rows.iter().collect();
        scan.hear_answers(&rows, &[TAB].into());
    }

    fn note(scan: &ScanRun) -> String {
        scan.notes(Lang::En).concat()
    }

    #[test]
    fn a_start_page_that_asks_for_a_sign_in_stands_on_top_of_the_report_of_both_scans() {
        for (lang, said) in [
            (
                Lang::En,
                "> The start page asked for a sign-in (HTTP 401). No other page of the site opened",
            ),
            (
                Lang::Ko,
                "> 시작 페이지가 로그인을 요구했습니다(HTTP 401). 사이트의 다른 페이지가 하나도 열리지 않아",
            ),
        ] {
            for mut scan in [red_team(), ScanRun::api_scan(LAB, None)] {
                hear(&scan, &[page("", 401)]);
                scan.set_report(Ok("# Findings".to_owned()), lang);
                assert!(scan.report.starts_with(said), "{}", scan.report);
            }
        }
    }

    #[test]
    fn the_note_names_the_way_to_sign_in_and_what_to_do() {
        let with_cookie = StoredRequest {
            request_headers: Some([("cookie".to_owned(), "a=b".to_owned())].into()),
            ..page("", 401)
        };
        let nothing =
            "No other page of the site opened, so this report covers almost nothing of the site.";
        let basic = "Rever shows no sign-in window for Basic. Add a Match & Replace rule that sets the Authorization header to Basic and the base64 of name:password, with this site as its URL filter. Then scan again.";
        for (row, said, then) in [
            (
                page("", 401),
                "The start page asked for a sign-in (HTTP 401).",
                "Sign in to the site in a tab and scan again.",
            ),
            (
                asks("Bearer realm=\"the shop\""),
                "The start page asked for a sign-in (HTTP 401, Bearer).",
                "Sign in to the site in a tab and scan again.",
            ),
            (
                asks("Basic realm=\"desk\""),
                "The start page asked for a sign-in (HTTP 401, Basic).",
                basic,
            ),
            (
                asks("Negotiate\nBasic realm=\"desk\""),
                "The start page asked for a sign-in (HTTP 401, Basic).",
                basic,
            ),
            (
                asks("Digest realm=\"desk\", qop=\"auth\""),
                "The start page asked for a sign-in (HTTP 401, Digest).",
                "Rever cannot answer Digest. Start the scan at a page of the site that opens without a sign-in.",
            ),
            (
                with_cookie,
                "The start page asked for a sign-in (HTTP 401).",
                "If you were signed in before, that login may have ended. Sign in to the site in a tab and scan again.",
            ),
            (
                page("", 403),
                "The site refused the start page (HTTP 403).",
                "If the page needs a sign-in, sign in to the site in a tab and scan again.",
            ),
        ] {
            let scan = red_team();
            hear(&scan, &[row]);
            assert_eq!(note(&scan), format!("{said} {nothing} {then}"));
            let korean = scan.notes(Lang::Ko).concat();
            assert!(!korean.contains('{'), "{korean}");
        }
    }

    #[test]
    fn only_the_last_answer_of_the_start_page_counts() {
        let at = |row: StoredRequest, later: u64| StoredRequest {
            started_at: row.started_at + later,
            ..row
        };
        let elsewhere = StoredRequest {
            tab_id: Some(TAB + 1),
            ..page("", 401)
        };
        let before = StoredRequest {
            started_at: 1,
            ..page("", 401)
        };
        let script = StoredRequest {
            resource_type: "Fetch".to_owned(),
            ..page("", 401)
        };
        let leads_to = |to: &str| StoredRequest {
            went_to: Some(to.to_owned()),
            ..page("", 401)
        };
        let now = page("", 200).started_at;
        let at_once = |row: StoredRequest| StoredRequest {
            started_at: now,
            ..row
        };
        let private = format!("{LAB}private");
        let hops = [page("", 302), leads_to(&private)].map(at_once);
        let [first, last] = hops.clone();
        for (rows, refused) in [
            (vec![page("", 401)], true),
            // It signed in again by itself. The rows come in no order.
            (vec![at(page("", 200), 9), page("", 401)], false),
            (vec![page("", 200), at(page("", 401), 9)], true),
            // A site with no time takes nothing back.
            (vec![page("", 401), at(page("", 429), 9)], true),
            (vec![page("", 200)], false),
            (vec![page("", 404)], false),
            (vec![page("orders", 401)], false),
            (vec![elsewhere], false),
            (vec![before], false),
            (vec![script], false),
            (vec![leads_to(&private)], true),
            // Both hops of it in one millisecond.
            (hops.to_vec(), true),
            (vec![last, first], true),
            // That host says no, and not the site.
            (vec![leads_to("https://accounts.other.test/")], false),
            (vec![at_once(page("", 401)), at(page("", 302), 9)], false),
        ] {
            let mut scan = red_team();
            scan.start_book();
            hear(&scan, &rows);
            let told: Vec<_> = rows.iter().map(|row| (&row.url, row.status)).collect();
            assert_eq!(scan.start_was_refused(), refused, "{told:?}");
        }
    }

    /// The scan goes to `https` with the site, and to no other app of the same computer.
    #[test]
    fn a_refusal_at_the_port_where_the_start_page_lands_counts() {
        for (from, to, refused) in [
            ("http://10.0.0.5/", "https://10.0.0.5/", true),
            ("http://localhost/", "https://localhost/", true),
            ("http://localhost:3000/", "http://localhost:4000/", false),
            ("http://10.0.0.5/", "https://10.0.0.6/", false),
        ] {
            let mut scan = ScanRun::new(from, 4, "full");
            let leads = |path: &str, status: u16| StoredRequest {
                url: format!("{from}{path}"),
                went_to: Some(format!("{to}{path}")),
                ..page("", status)
            };
            scan.show_page(from);
            scan.show_page(&format!("{from}help"));
            hear(&scan, &[leads("", 401), leads("help", 200)]);
            assert_eq!(scan.start_was_refused(), refused, "{to}");
            assert_eq!(scan.refused_start().is_some(), refused, "{to}");
            let opened = note(&scan).contains("Other pages of the site that opened: 1.");
            assert_eq!(opened, refused, "{to}: {}", note(&scan));
        }
    }

    /// The sessions of a scan sign out and ask as nobody.
    #[test]
    fn a_refusal_after_the_start_page_was_read_says_nothing_about_the_start() {
        let mut scan = red_team();
        scan.started_ms -= 9;
        scan.start_book();
        scan.book.looked = 1;
        scan.note_start();
        let read = scan.start.get_mut().read_ms.unwrap();
        let sent = |status: u16, at: u64| StoredRequest {
            started_at: at,
            ..page("", status)
        };
        hear(&scan, &[sent(200, read - 1), sent(401, read + 1)]);
        assert_eq!(note(&scan), "");
        // One that was slow was asked for before that.
        hear(&scan, &[sent(401, read), sent(200, read + 1)]);
        assert!(note(&scan).starts_with("The start page asked for a sign-in"));
    }

    /// A wall can let the browser in some seconds after it said no.
    #[test]
    fn a_start_page_that_comes_up_late_takes_the_refusal_of_an_api_scan_back() {
        let sent = |status: u16, at: u64| StoredRequest {
            started_at: at,
            ..page("", status)
        };
        let read = page("", 200).started_at + 100;
        let elsewhere = StoredRequest {
            tab_id: Some(TAB + 1),
            ..sent(200, read + 1)
        };
        for (later, refused) in [
            (vec![sent(200, read + 1)], false),
            (vec![sent(304, read + 1)], false),
            (vec![sent(200, read + 1), sent(401, read + 2)], false),
            (vec![sent(401, read + 1)], true),
            (vec![sent(302, read + 1)], true),
            (vec![elsewhere], true),
        ] {
            let scan = ScanRun::api_scan(LAB, None);
            scan.start.borrow_mut().read_ms = Some(read);
            let told: Vec<_> = later.iter().map(|row| (row.status, row.tab_id)).collect();
            let rows: Vec<StoredRequest> = [sent(403, read - 1)].into_iter().chain(later).collect();
            hear(&scan, &rows);
            assert_eq!(scan.start_was_refused(), refused, "{told:?}");
        }
    }

    /// The session that looks for a sign-in opens the page in a tab that is none of the scan's.
    #[test]
    fn the_tab_of_the_sign_in_session_counts_until_the_scan_opens_its_own() {
        let mut scan = red_team();
        let of_session = StoredRequest {
            tab_id: Some(TAB + 1),
            ..page("", 401)
        };
        hear(&scan, std::slice::from_ref(&of_session));
        assert!(scan.start_was_refused());
        scan.start_book();
        hear(&scan, &[of_session, page("", 200)]);
        assert!(!scan.start_was_refused());
    }

    #[test]
    fn the_addresses_that_a_refusal_names_are_read_like_the_links_of_a_page() {
        let mut asks = page("", 401);
        asks.response_headers = Some([("Location".to_owned(), "welcome".to_owned())].into());
        let body = json!({
            "error": "sign in first",
            "code": "http_unauthorized",
            "hint": "/ is closed",
            "next": [{ "to": "/help" }, "https://other.test/a", "/logo.png", "/logout"],
        });
        asks.response_body = Some(body.to_string());
        let mut scan = ScanRun::api_scan(LAB, None);
        hear(&scan, &[asks]);
        scan.links_collected(0, "[]");
        let mut found = scan.links.clone();
        found.sort();
        assert_eq!(
            found,
            ["", "help", "welcome"].map(|page| format!("{LAB}{page}"))
        );
        let of_other = scan
            .with_start_names(&format!("{LAB}help"), "[]")
            .into_owned();
        assert_eq!(of_other, "[]");
    }

    #[test]
    fn a_search_before_the_scan_takes_the_only_fetch_with_its_address_and_time() {
        let row = |id: &str, method: &str, kind: &str, path: &str, started_at: u64| {
            Arc::new(StoredRequest {
                request_id: id.to_owned(),
                method: method.to_owned(),
                url: format!("{LAB}{path}"),
                resource_type: kind.to_owned(),
                started_at,
                ..StoredRequest::default()
            })
        };
        let fetch = |url: String, from: u64, until: u64| PageFetch { url, from, until };
        let rows = [
            // The page asked for the same in the same moment, and once more later.
            row("later", "GET", "XHR", "status", 21),
            row("one", "GET", "XHR", "status", 20),
            row("two", "GET", "Fetch", "status", 10),
            row("early", "GET", "XHR", "status", 9),
            // What a page of the site sends to nearly the same address in that time.
            row("spelling", "GET", "XHR", "admin", 15),
            row("query", "GET", "XHR", "health?deep=1", 15),
            row("page", "GET", "Document", "health", 15),
            row("head", "HEAD", "XHR", "health", 15),
            row("word", "GET", "XHR", "health", 15),
        ];
        let mut scan = ScanRun::new(LAB, None, "full");
        let mut left_out = |fetches: &[PageFetch]| {
            scan.leave_out_searches(&rows, fetches);
            let mut ids: Vec<String> = scan.searched_before.iter().cloned().collect();
            ids.sort();
            ids
        };
        let status = |from, until| fetch(format!("{LAB}status"), from, until);
        // Nobody can tell which of the two the page sent.
        assert_eq!(left_out(&[status(10, 20)]), [""; 0]);
        assert_eq!(left_out(&[status(11, 20)]), ["one"]);
        assert_eq!(left_out(&[status(10, 19)]), ["two"]);
        let others = [
            fetch(format!("{LAB}admin/"), 10, 20),
            fetch(format!("{LAB}health#top"), 10, 20),
            fetch("http://127.0.0.1:1/status".to_owned(), 10, 20),
            fetch("status".to_owned(), 10, 20),
        ];
        assert_eq!(left_out(&others), ["word"]);
    }

    #[test]
    fn only_a_page_that_the_search_for_paths_got_is_opened_and_only_once() {
        let fetched = |path: &str, status: u16, tab: u64| StoredRequest {
            resource_type: "Fetch".to_owned(),
            mime_type: Some("text/html".to_owned()),
            tab_id: Some(tab),
            ..page(path, status)
        };
        let absent = format!("{ABSENT_MARKER}x1");
        // The search is in a tab that is none of the scan's, and a session searched before it.
        let other = TAB + 1;
        let mut of_session = fetched(&absent, 401, other + 1);
        of_session.started_at -= 1;
        for (missing, found) in [(401, vec!["status"]), (200, Vec::new())] {
            let mut early = fetched("early", 200, other);
            early.started_at -= 1;
            let rows = [
                page("", 401),
                fetched(&absent, missing, other),
                fetched("status", 200, other),
                fetched("status?a=1", 200, other),
                fetched("admin/", 401, other),
                fetched("way-in", 200, TAB),
                early,
                of_session.clone(),
            ];
            let mut scan = red_team();
            hear(&scan, &rows);
            let found: Vec<String> = found.iter().map(|page| format!("{LAB}{page}")).collect();
            assert_eq!(scan.take_found_pages(), json!(found).to_string());
            hear(&scan, &rows);
            assert_eq!(scan.take_found_pages(), "[]");
        }
    }

    /// `/` leads to a page that says no: the start page itself said nothing of the kind.
    #[test]
    fn a_start_page_that_leads_to_a_refusal_is_no_call() {
        for (from, to, is_call) in [
            (LAB, None, true),
            (LAB, Some("http://127.0.0.1:8099/private"), false),
            // The site writes its own address in full.
            ("http://shop.test/a", Some("https://www.shop.test/a/"), true),
            (
                "http://shop.test/a",
                Some("https://shop.test/a?in=1"),
                false,
            ),
        ] {
            let scan = ScanRun::new(from, 4, "full");
            let row = StoredRequest {
                url: from.to_owned(),
                went_to: to.map(str::to_owned),
                ..page("", 401)
            };
            hear(&scan, std::slice::from_ref(&row));
            assert!(scan.start_was_refused());
            let refused = scan.refused_start();
            assert_eq!(refused.is_some(), is_call, "{to:?}");
            if let Some((page, at)) = refused {
                let calls = as_call(&[CapturedRequest::from(&row)], &page, &at);
                let call = (calls[0].is_call, calls[0].url.as_str());
                assert_eq!(call, (true, to.unwrap_or(from)));
            }
        }
    }

    /// The frame of an app can come with a 401 and work all the same.
    #[test]
    fn a_scan_that_saw_calls_does_not_say_that_it_saw_almost_nothing() {
        let scan = red_team();
        let call = StoredRequest {
            resource_type: "Fetch".to_owned(),
            mime_type: Some("application/json".to_owned()),
            ..page("api/parts", 200)
        };
        hear(&scan, &[page("", 401), call]);
        let said = "Other pages of the site that opened: 0. The report covers only what the scan could reach.";
        assert!(note(&scan).contains(said), "{}", note(&scan));
        // Nor does one with a finding, which a check made without a page.
        let mut scan = red_team();
        hear(&scan, &[page("", 401)]);
        scan.findings = 1;
        assert!(note(&scan).contains(said), "{}", note(&scan));
    }

    /// Jenkins says 403 with a page that goes on to its sign-in by itself.
    #[test]
    fn the_page_that_a_refused_one_leads_on_to_counts() {
        let start = page("", 403);
        let from = start.started_at;
        let later = |path: &str, status: u16, after: u64| StoredRequest {
            started_at: from + after,
            ..page(path, status)
        };
        let sign_in = || later("login?from=%2F", 200, 9);
        let frame = StoredRequest {
            request_headers: Some([("Sec-Fetch-Dest".to_owned(), "iframe".to_owned())].into()),
            ..sign_in()
        };
        let elsewhere = StoredRequest {
            tab_id: Some(TAB + 1),
            ..sign_in()
        };
        let leads = |after: u64| StoredRequest {
            went_to: Some(format!("{LAB}login?from=%2Forders")),
            ..later("orders", 200, after)
        };
        for (rows, pages) in [
            (vec![sign_in()], 1),
            // Where it ends, and not each page on the way.
            (vec![later("way", 200, 5), sign_in()], 1),
            (vec![sign_in(), later("closed", 403, 20)], 0),
            // The scan opened a page that leads there too, in the same tab.
            (vec![sign_in(), leads(20)], 1),
            (vec![sign_in(), later("orders", 200, 20)], 2),
            (vec![frame], 0),
            (vec![elsewhere], 0),
            // The scan had read the page.
            (vec![later("login", 200, 101)], 0),
        ] {
            let mut scan = ScanRun::api_scan(LAB, None);
            scan.opened = vec![LAB.to_owned(), format!("{LAB}orders")];
            scan.start.get_mut().read_ms = Some(from + 100);
            let told: Vec<_> = rows.iter().map(|row| (&row.url, row.status)).collect();
            let told = format!("{told:?}");
            let rows: Vec<StoredRequest> = [start.clone()].into_iter().chain(rows).collect();
            hear(&scan, &rows);
            let said = match pages {
                0 => "No other page of the site opened".to_owned(),
                pages => format!("Other pages of the site that opened: {pages}."),
            };
            assert!(note(&scan).contains(&said), "{told}: {}", note(&scan));
        }
        // An API Scan that explores opens it as well, once with the query and once without.
        let mut scan = ScanRun::api_scan(LAB, None);
        hear(&scan, &[start.clone(), sign_in()]);
        scan.opened = ["", "login?from=%2F", "login"]
            .map(|path| format!("{LAB}{path}"))
            .into();
        hear(&scan, &[start, sign_in(), later("login", 200, 20)]);
        assert!(note(&scan).contains("that opened: 1."), "{}", note(&scan));
    }

    /// The browser can have a page from a visit before the scan: the site says 304 then, or it is
    /// not asked at all.
    #[test]
    fn a_page_and_a_call_that_the_browser_had_count_like_any_other() {
        let call = StoredRequest {
            resource_type: "Fetch".to_owned(),
            ..page("api/parts", 304)
        };
        let (none, one) = (
            "No other page of the site opened",
            "Other pages of the site that opened: 1.",
        );
        let links = r#"["http://127.0.0.1:8099/orders"]"#;
        let (opening, done) = (TabStatus::Opening, TabStatus::Done);
        for (path, row, links, status, said) in [
            ("help", Some(page("help", 304)), "[]", done, Some(one)),
            (
                "help",
                Some(call),
                "[]",
                opening,
                Some("Other pages of the site that opened: 0."),
            ),
            // The capture has no row of it.
            ("help", None, links, done, Some(one)),
            ("help", None, "[]", done, None),
            ("help", None, "[]", opening, Some(none)),
            // The refused page again.
            ("#/parts", None, links, done, Some(none)),
            // A refusal has links too.
            ("help", Some(page("help", 403)), links, done, Some(none)),
        ] {
            let mut scan = red_team();
            let other = format!("{LAB}{path}");
            scan.show_page(LAB);
            scan.show_page(&other);
            scan.mark_tile(&other, status, 0);
            scan.on_tab.insert(3, other);
            scan.links_collected(3, links);
            let rows: Vec<StoredRequest> = [page("", 401)].into_iter().chain(row).collect();
            hear(&scan, &rows);
            let note = note(&scan);
            match said {
                Some(said) => assert!(note.contains(said), "{said}: {note}"),
                None => assert_eq!(
                    note,
                    "The start page asked for a sign-in (HTTP 401). Sign in to the site in a tab and scan again."
                ),
            }
        }
    }

    /// Two pages that both lead to the sign-in are one page.
    #[test]
    fn the_note_counts_the_pages_that_opened_all_the_same() {
        let mut scan = red_team();
        let at = |path: &str| format!("{LAB}{path}");
        scan.opened = ["", "help", "orders", "users", "admin", "way-out"]
            .map(at)
            .into();
        let leads = |path: &str| StoredRequest {
            went_to: Some(at(&format!("sign-in?next=/{path}"))),
            ..page(path, 200)
        };
        let away = StoredRequest {
            went_to: Some("https://accounts.other.test/".to_owned()),
            ..page("way-out", 200)
        };
        // A session opened the last one, and it is no page of the scan.
        let start = page("", 401);
        let read = start.started_at + 100;
        scan.start.get_mut().read_ms = Some(read);
        let of_session = StoredRequest {
            started_at: read + 1,
            ..page("other", 200)
        };
        let rows = [
            start,
            page("help", 200),
            leads("orders"),
            leads("users"),
            page("admin", 403),
            away,
            of_session,
        ];
        hear(&scan, &rows);
        let said = "Other pages of the site that opened: 2. The report covers only what the scan could reach.";
        assert!(note(&scan).contains(said), "{}", note(&scan));
        let korean = scan.notes(Lang::Ko).concat();
        assert!(korean.contains("열린 다른 페이지는 2개입니다."), "{korean}");
    }

    #[test]
    fn a_scan_that_was_stopped_before_its_start_page_was_read_does_not_go_on() {
        for mut scan in [red_team(), ScanRun::api_scan(LAB, None)] {
            hear(&scan, &[page("", 401)]);
            scan.stop();
            let mut nobody = |_: &str| Err("no session".to_owned());
            for _ in 0..3 {
                scan.pump(&mut nobody, &[]);
            }
            let lines = scan.log.iter().map(|line| line.text.as_str());
            let said: Vec<&str> = lines.filter(|line| line.contains("start page")).collect();
            let line = "The start page asked for a sign-in (HTTP 401). Sign in to the site in a tab and scan again.";
            assert_eq!(said, [line]);
        }
    }

    #[test]
    fn the_log_says_once_that_the_start_page_asked_for_a_sign_in() {
        let mut scan = red_team();
        let mut turn = live_turn(LAB);
        turn.outcome.final_text = "PUBLIC".to_owned();
        turn.done = true;
        scan.turn = Some(turn);
        let rows = [asks("Basic realm=\"desk\"")];
        hear(&scan, &rows);
        let mut nobody = |_: &str| Err("no session".to_owned());
        scan.pump(&mut nobody, &[]);
        let lines = |scan: &ScanRun| -> Vec<String> {
            scan.log.iter().map(|line| line.text.clone()).collect()
        };
        let asked = |scan: &ScanRun| {
            let says = "The start page asked for a sign-in (HTTP 401, Basic).";
            let lines = lines(scan);
            lines.iter().filter(|line| line.starts_with(says)).count()
        };
        let auth = "Not signed in (continuing as public scan)".to_owned();
        assert!(lines(&scan).contains(&auth), "{:?}", lines(&scan));
        assert_eq!(asked(&scan), 0);
        scan.book.looked = 1;
        for _ in 0..3 {
            hear(&scan, &rows);
            scan.pump(&mut nobody, &[]);
        }
        assert_eq!(asked(&scan), 1, "{:?}", lines(&scan));
    }
}
