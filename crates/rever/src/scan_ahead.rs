//! The readers of an API scan's report: the analysts of its endpoints and answers, and the
//! summaries. What they read is put together here from what the scan has so far, so that
//! they can begin while the last agents of the scan still work ([`Ahead`]). At its end the
//! report asks only about what is new or changed since, and everything they are asked is a
//! line the report would ask about as well.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rever_analysis::endpoint_template::{fold_item_codes, template_path};
use rever_analysis::item_places::ItemPlaces;
use rever_analysis::source_scan::{Templates, declared_routes};
use rever_cli_spec::shelf::ShelfSite;
use rever_core::traffic::StoredRequest;
use rever_scan_report::{ReportInput, ReportMeta};
use rever_ui_apimap::api_map_panel::{ApiEndpoint, host_of};
use rever_ui_kit::i18n::Lang;
use serde_json::Value;

use crate::scan::Seats;
use crate::scan_analysts::{Answers, Shown, Step};
use crate::scan_items::{Names, names_behind};
use crate::scan_params::KeptCalls;
use crate::scan_report::{ApiHosts, SiteCalls};
use crate::scan_summary::{
    Item, Model, NO_LIMIT, Outcome, ended, prompt_version, summarize_together,
};
use crate::summary_store::Store;

/// What a scan has at one moment, copied out so that nothing waits on its locks.
pub(crate) struct Sources {
    pub(crate) target: String,
    /// When the scan started.
    pub(crate) since: u64,
    pub(crate) live: Vec<Arc<StoredRequest>>,
    pub(crate) kept: KeptCalls,
    pub(crate) tabs: HashSet<u64>,
    pub(crate) calls: SiteCalls,
    /// The map of the scan.
    pub(crate) map: Vec<ApiEndpoint>,
    pub(crate) shelf: Vec<ShelfSite>,
    /// The addresses the scan opened as pages.
    pub(crate) pages: Vec<String>,
}

/// The rows of a report made from [`Sources`], and what its readers are asked about.
pub(crate) struct Rows {
    pub(crate) captured: Vec<StoredRequest>,
    pub(crate) calls: SiteCalls,
    pub(crate) hosts: ApiHosts,
    pub(crate) input: ReportInput,
    /// The endpoints, for the API analyst and the summaries.
    pub(crate) items: Vec<Item>,
    /// The answers of the server, for its analyst.
    pub(crate) answers: Vec<Shown>,
    pub(crate) items_of: ItemNames,
    /// The names behind the endpoints whose address has a slot.
    pub(crate) names: Names,
}

/// Which parts of the addresses of a site are the names and the codes of items.
#[derive(Default)]
pub(crate) struct ItemNames {
    templates: Templates,
    /// Paths with a word that only looks like the name of an item: a script spells it.
    words: HashSet<String>,
    places: ItemPlaces,
}

impl ItemNames {
    /// `path` with `:id` for each item. `None` when that changes nothing. A code reads as one in
    /// every address, also in one that no captured row has any more.
    pub(crate) fn fold(&self, method: &str, path: &str) -> Option<String> {
        let folded = self.templates.fold(method, path);
        let folded = folded.filter(|_| !self.words.contains(path));
        let folded = fold_item_codes(folded.as_deref().unwrap_or(path)).or(folded);
        let places = self.places.fold(folded.as_deref().unwrap_or(path));
        places.or(folded)
    }
}

impl Sources {
    pub(crate) fn read(self) -> Rows {
        use crate::{scan_params, scan_report, scan_summary};
        let (target, since) = (self.target.as_str(), self.since);
        let mut captured = self.kept.merged(&self.live, since, &self.tabs);
        let (mut map, mut shelf, mut pages) = (self.map, self.shelf, self.pages);
        split_batches(&mut captured, &mut map, &mut shelf);
        let called = called_as_sent(&captured, &map);
        let items_of = fold_declared(target, &mut captured, &mut map, &mut shelf, &mut pages);
        leave_out_pages(&pages, &captured, &mut map, &mut shelf);
        let mut calls = self.calls;
        calls.read(&captured, target, since, &self.tabs);
        for site in &mut shelf {
            let origin = site.base_url.clone();
            site.endpoints
                .retain(|e| !calls.is_file_on_shelf(&e.command.method, &origin, &e.command.path));
        }
        calls.include_scan_map(&map);
        let seen = scan_report::api_seen(map, since);
        let seen = scan_report::scope_seen(seen, &calls, target);
        let mut hosts = scan_report::report_hosts(shelf, &seen, &calls, target, &captured);
        scan_params::mark(&mut hosts, &captured, &seen);
        let meta = ReportMeta::default();
        let mut input = scan_report::api_report_input(meta, target, &seen, &hosts, since);
        let masked = scan_summary::credential_names(&input.endpoints, &captured);
        let of_site = captured.iter();
        let of_site = of_site.filter(|row| scan_report::same_site(target, &row.url));
        let of_site: Vec<&StoredRequest> = of_site.collect();
        let written = spelled_in(&of_site);
        let names = names_behind(&input.endpoints, &called, &items_of.places, written);
        let mut items = scan_summary::report_items(&mut input.endpoints, &captured);
        for item in &mut items {
            item.names = names.get(&item.key).cloned().unwrap_or_default();
        }
        let answers =
            crate::scan_analysts::server_answers(target, &input.endpoints, &captured, &masked);
        Rows {
            captured,
            calls,
            hosts,
            input,
            items,
            answers,
            items_of,
            names,
        }
    }
}

/// Each address that was called, by host, method and path, before anything is folded.
fn called_as_sent(
    captured: &[StoredRequest],
    map: &[ApiEndpoint],
) -> BTreeSet<(String, String, String)> {
    let host = |origin: &str| {
        host_of(&ApiEndpoint {
            origin: origin.to_owned(),
            ..ApiEndpoint::default()
        })
    };
    let rows = captured.iter().filter_map(|row| {
        let url = url::Url::parse(&row.url).ok()?;
        let origin = url.origin().ascii_serialization();
        Some((host(&origin), row.method.clone(), url.path().to_owned()))
    });
    let of_map = map
        .iter()
        .map(|ep| (host(&ep.origin), ep.method.clone(), ep.path.clone()));
    rows.chain(of_map).collect()
}

/// The procedures that the last part of `path` names, when it is a list of them, and what stands
/// before: `/rpc/` with `a.count` and `b.list` of `/rpc/a.count,b.list`.
fn procedures(path: &str) -> Option<(&str, Vec<&str>)> {
    let (_, last) = path.rsplit_once('/')?;
    let names: Vec<&str> = last.split(',').collect();
    let plain = |c: char| c.is_alphanumeric() || matches!(c, '.' | '_' | '-');
    let is_name = |name: &&str| name.contains(char::is_alphabetic) && name.chars().all(plain);
    let all = names.len() > 1 && names.iter().all(is_name);
    all.then(|| (&path[..path.len() - last.len()], names))
}

/// The answers of `row` to its `count` procedures, each by itself, when it has one for each and all
/// say what came of it: `[{"result":..},{"error":..}]`.
fn answers_of_batch(row: &StoredRequest, count: usize) -> Option<Vec<Value>> {
    let body: Value = serde_json::from_str(row.response_body.as_deref()?).ok()?;
    let Value::Array(answers) = body else {
        return None;
    };
    let says = |one: &Value| one.get("result").is_some() || one.get("error").is_some();
    (answers.len() == count && answers.iter().all(says)).then_some(answers)
}

/// Whether `row` sent the procedures `names` in one request. Several items in one address look the
/// same, `/coins/bitcoin,ethereum`, and are one call. So the request has to say it, with what it
/// gives to each by its number (`batch=1` and `input={"0":..}`) or with names that have a part for
/// their router, or the answer does.
fn is_batch(row: &StoredRequest, names: &[&str]) -> bool {
    let Ok(url) = url::Url::parse(&row.url) else {
        return false;
    };
    let query = |name: &str| url.query_pairs().find(|(own, _)| own == name);
    let numbered = |text: &str| {
        let given: Option<Value> = serde_json::from_str(text).ok();
        given.is_some_and(|given| given.get("0").is_some())
    };
    let input = query("input").is_some_and(|(_, input)| numbered(&input))
        || row.request_text().is_some_and(|body| numbered(&body));
    let says = query("batch").is_some_and(|(_, value)| value == "1");
    says && (input || names.iter().all(|name| name.contains('.')))
        || answers_of_batch(row, names.len()).is_some()
}

/// A client can send all its calls of one moment in one request, as `httpBatchLink` of tRPC does:
/// `/api/trpc/a.count,b.list?batch=1`. Each procedure that such an address names is a call, and
/// the address is none. One that nothing proves to be a batch stays as it was called.
fn split_batches(
    captured: &mut Vec<StoredRequest>,
    map: &mut Vec<ApiEndpoint>,
    shelf: &mut [ShelfSite],
) {
    let mut batches: HashSet<String> = HashSet::new();
    for row in captured.iter() {
        let Ok(url) = url::Url::parse(&row.url) else {
            continue;
        };
        let path = url.path().replace("%2C", ",");
        if procedures(&path).is_some_and(|(_, names)| is_batch(row, &names)) {
            batches.insert(path);
        }
    }
    if batches.is_empty() {
        return;
    }
    let parts = |path: &str| -> Option<Vec<String>> {
        let path = path.replace("%2C", ",");
        let (before, names) = procedures(&path).filter(|_| batches.contains(&path))?;
        Some(names.iter().map(|name| format!("{before}{name}")).collect())
    };
    let mut rows: Vec<StoredRequest> = Vec::new();
    for row in std::mem::take(captured) {
        let Some((url, parts)) = url::Url::parse(&row.url)
            .ok()
            .and_then(|url| Some((url.clone(), parts(url.path())?)))
        else {
            rows.push(row);
            continue;
        };
        let answers = answers_of_batch(&row, parts.len());
        rows.extend(parts.iter().enumerate().map(|(at, path)| {
            let mut url = url.clone();
            url.set_path(path);
            let own = answers.as_ref().map(|answers| answers[at].to_string());
            StoredRequest {
                url: url.to_string(),
                response_body: own.or_else(|| row.response_body.clone()),
                ..row.clone()
            }
        }));
    }
    *captured = rows;
    let mut split: Vec<ApiEndpoint> = Vec::new();
    for ep in std::mem::take(map) {
        for path in parts(&ep.path).unwrap_or_else(|| vec![ep.path.clone()]) {
            let mut one = ep.clone();
            one.key = format!("{} {}{path}", one.method, one.origin);
            one.path = path;
            match split.iter_mut().find(|row| row.key == one.key) {
                Some(row) => row.absorb(one),
                None => split.push(one),
            }
        }
    }
    *map = split;
    for site in shelf {
        site.endpoints.retain(|e| parts(&e.command.path).is_none());
    }
}

/// A page that a script of the site loaded is no endpoint: a GET of an address that the scan
/// opened as one, whose answers are all whole documents. A piece of HTML is a call.
fn leave_out_pages(
    pages: &[String],
    captured: &[StoredRequest],
    map: &mut Vec<ApiEndpoint>,
    shelf: &mut [ShelfSite],
) {
    let place = |url: &str| {
        let url = url::Url::parse(url).ok()?;
        let path = template_path(url.path());
        Some((url.origin().ascii_serialization(), path))
    };
    let opened: HashSet<(String, String)> = pages.iter().filter_map(|page| place(page)).collect();
    // Whether each place was answered with documents alone.
    let mut documents: HashMap<(String, String), bool> = HashMap::new();
    for row in captured.iter().filter(|row| row.method == "GET") {
        let (Some(at), Some(body)) = (place(&row.url), row.response_body.as_deref()) else {
            continue;
        };
        let head: String = body.trim_start().chars().take(2_000).collect();
        let head = head.to_ascii_lowercase();
        let whole = head.starts_with('<') && (head.contains("<html") || head.contains("<title"));
        *documents.entry(at).or_insert(true) &= whole;
    }
    let is_page = |method: &str, origin: &str, path: &str| {
        let at = (origin.to_owned(), template_path(path));
        method == "GET" && opened.contains(&at) && documents.get(&at) == Some(&true)
    };
    map.retain(|ep| !is_page(&ep.method, &ep.origin, &ep.path));
    for site in shelf {
        let origin = site.base_url.clone();
        site.endpoints.retain(|e| {
            let path = e.command.path.split('/');
            let path = path.map(|part| if part.starts_with('{') { ":id" } else { part });
            let path = path.collect::<Vec<_>>().join("/");
            !is_page(&e.command.method, &origin, &path)
        });
    }
}

/// Whether a script among `rows` spells a word out behind the part of an address before it: `me`
/// behind `users` in `fetch("/api/users/me")`. What a script tag asks a program for is an answer.
fn spelled_in<'a>(rows: &[&'a StoredRequest]) -> impl FnMut(&str, &str) -> bool + use<'a> {
    let answer = |row: &StoredRequest| {
        row.resource_type == "Script" && rever_cli_spec::calls::is_api_call(row)
    };
    let scripts = rows
        .iter()
        .filter(|row| crate::scan_report::is_script_file(row) && !answer(row));
    let scripts: Vec<&str> = scripts
        .filter_map(|row| row.response_body.as_deref())
        .collect();
    let mut behind: HashMap<String, HashSet<&str>> = HashMap::new();
    move |before, word| {
        if !behind.contains_key(before) {
            let start = format!("{before}/");
            let rests = scripts.iter().flat_map(|script| {
                let places = script.match_indices(&start);
                places.map(move |(at, start)| &script[at + start.len()..])
            });
            let ends = ['"', '\'', '`', '/', '?'];
            let words = rests.filter_map(|rest| Some(&rest[..rest.find(ends)?]));
            behind.insert(before.to_owned(), words.collect());
        }
        behind[before].contains(word)
    }
}

/// The paths of `map` that `templates` would fold and whose word a script spells out behind the
/// part before it ([`spelled_in`]). The name of an item is data, and no script has it.
fn words_of_scripts(
    rows: &[&StoredRequest],
    templates: &Templates,
    map: &[ApiEndpoint],
) -> HashSet<String> {
    let mut spells = spelled_in(rows);
    let is_word = |ep: &&ApiEndpoint| {
        let Some(folded) = templates.fold(&ep.method, &ep.path) else {
            return false;
        };
        let parts: Vec<&str> = ep.path.split('/').collect();
        let mut pairs = parts.windows(2).zip(folded.split('/').skip(1));
        pairs.any(|(pair, now)| now == ":id" && pair[1] != now && spells(pair[0], pair[1]))
    };
    let of_words = map.iter().filter(is_word);
    of_words.map(|ep| ep.path.clone()).collect()
}

/// Write `:id` for each item that a route of the site has in its path, where a page called it
/// with a name: `/things/blue` and `/things/red` are one endpoint when an answer declares
/// `/things/{thing}`, or lists both of them ([`crate::scan_items`]). The rows, the map, the
/// shelf and the `pages` the scan opened all go by the address.
fn fold_declared(
    target: &str,
    captured: &mut [StoredRequest],
    map: &mut Vec<ApiEndpoint>,
    shelf: &mut [ShelfSite],
    pages: &mut [String],
) -> ItemNames {
    let of_site: Vec<&StoredRequest> = captured
        .iter()
        .filter(|row| crate::scan_report::same_site(target, &row.url))
        .filter(|row| row.response_body_base64 != Some(true))
        .collect();
    let texts: Vec<(&str, &str)> = of_site
        .iter()
        .filter_map(|row| Some((row.url.as_str(), row.response_body.as_deref()?)))
        .filter(|(_, body)| !body.trim_start().starts_with('<'))
        .collect();
    let routes = declared_routes(&texts, &crate::scan_report::sent_calls(map));
    let mut templates = Templates::of(&routes);
    crate::scan_items::learn(&of_site, &mut templates);
    let words = words_of_scripts(&of_site, &templates, map);
    let mut places = ItemPlaces::default();
    for row in &of_site {
        if let Ok(url) = url::Url::parse(&row.url) {
            places.learn(url.path());
        }
    }
    for ep in map.iter() {
        places.learn(&ep.path);
    }
    let items = ItemNames {
        templates,
        words,
        places,
    };
    let fold = |method: &str, path: &str| items.fold(method, path);
    let rows = captured.iter_mut().map(|row| (&*row.method, &mut row.url));
    for (method, address) in rows.chain(pages.iter_mut().map(|page| ("GET", page))) {
        let Ok(mut url) = url::Url::parse(address) else {
            continue;
        };
        if let Some(path) = fold(method, url.path()) {
            url.set_path(&path);
            *address = url.to_string();
        }
    }
    for site in shelf {
        site.fold_by(fold);
    }
    let mut folded: Vec<ApiEndpoint> = Vec::new();
    for mut ep in std::mem::take(map) {
        if let Some(path) = fold(&ep.method, &ep.path) {
            ep.key = format!("{} {}{path}", ep.method, ep.origin);
            ep.path = path;
        }
        match folded.iter_mut().find(|row| row.key == ep.key) {
            Some(row) => row.absorb(ep),
            None => folded.push(ep),
        }
    }
    *map = folded;
    items
}

/// How the readers of a scan are asked.
pub(crate) struct Readers<F> {
    pub(crate) lang: Lang,
    pub(crate) agents: usize,
    pub(crate) seats: Arc<Seats>,
    pub(crate) model: F,
    /// The summaries of earlier scans: none is asked for again.
    pub(crate) store: Option<Store>,
}

/// The readers that began before the report. They leave one seat free, so that the next
/// agent on a page never waits for all of them.
#[derive(Default)]
pub(crate) struct Ahead {
    scan: Option<u64>,
    step: Step,
    asked: Arc<Mutex<Asked>>,
}

/// What was asked so far and is answered or on its way.
#[derive(Default)]
struct Asked {
    items: Vec<Item>,
    answers: Vec<Shown>,
    summaries: Vec<Item>,
    /// The summaries that came of it.
    outcome: Outcome,
    /// The report took the rest ([`Ahead::rest`]) and counts on all of this.
    counted_on: bool,
    /// What is on its way to a summary, or came back without one after that, and why.
    open: Vec<Item>,
    failed: Option<String>,
}

fn not_in<T: Clone + PartialEq>(all: &[T], known: &[T]) -> Vec<T> {
    all.iter()
        .filter(|one| !known.contains(one))
        .cloned()
        .collect()
}

impl Ahead {
    /// Ask about what the scan that started at `scan` has now and was not asked about yet.
    pub(crate) fn start<M: Model + Send + 'static>(
        &mut self,
        scan: u64,
        sources: Sources,
        readers: Readers<impl Fn() -> M + Send + Sync + 'static>,
        wake: impl FnOnce() + Send + 'static,
    ) {
        if self.scan != Some(scan) {
            (self.scan, self.asked) = (Some(scan), Arc::default());
        }
        let asked = self.asked.clone();
        let work = move |stop: &AtomicBool, answers: &Mutex<Answers>| {
            let rows = sources.read();
            ask(&asked, &rows.items, &rows.answers, &readers, stop, answers);
        };
        self.step.start(scan, work, wake);
    }

    /// What of `items` and `answers` is left to ask for the report of the scan: for the API
    /// analyst, for the server analyst and for a summary. What is on its way is not, and
    /// from now on it is asked again here when it fails.
    pub(crate) fn rest(
        &self,
        scan: u64,
        items: &[Item],
        answers: &[Shown],
    ) -> (Vec<Item>, Vec<Shown>, Vec<Item>) {
        if self.scan != Some(scan) {
            return (items.to_vec(), answers.to_vec(), items.to_vec());
        }
        let mut asked = lock(&self.asked);
        asked.counted_on = true;
        (
            not_in(items, &asked.items),
            not_in(answers, &asked.answers),
            not_in(items, &asked.summaries),
        )
    }

    /// Whether sessions of the scan still run.
    pub(crate) fn runs(&self, scan: u64) -> bool {
        self.step.started(scan)
    }

    /// What the analysts answered, once they ended or were stopped.
    pub(crate) fn take(&mut self, scan: u64) -> Option<Answers> {
        self.step.take(scan)
    }

    /// The summaries of the scan so far, and what of them the report will not have.
    pub(crate) fn outcome(&self, scan: u64) -> Outcome {
        if self.scan != Some(scan) {
            return Outcome::default();
        }
        let asked = lock(&self.asked);
        let mut outcome = asked.outcome.clone();
        if !asked.open.is_empty() {
            let none = |item: &&Item| !outcome.summaries.contains_key(&item.key);
            outcome.asked += asked.open.iter().filter(none).count();
            outcome.failed = asked.failed.clone();
        }
        outcome
    }

    /// The sessions, for who stops the scan.
    pub(crate) fn step(&mut self) -> &mut Step {
        &mut self.step
    }
}

fn ask<M: Model + Send>(
    asked: &Mutex<Asked>,
    items: &[Item],
    answers_shown: &[Shown],
    readers: &Readers<impl Fn() -> M + Send + Sync>,
    stop: &AtomicBool,
    answers: &Mutex<Answers>,
) {
    use crate::scan_analysts::{api_questions, server_questions};
    let lang = readers.lang;
    let (items, shown, mut summaries) = {
        let mut asked = lock(asked);
        if asked.counted_on {
            // The report was faster and asks about everything.
            return;
        }
        let summaries = not_in(items, &asked.summaries);
        let summaries = match &readers.store {
            Some(store) => store.reuse(summaries, lang, &prompt_version()).0,
            None => summaries,
        };
        let new = (
            not_in(items, &asked.items),
            not_in(answers_shown, &asked.answers),
            summaries,
        );
        asked.items.extend(new.0.iter().cloned());
        asked.answers.extend(new.1.iter().cloned());
        asked.summaries.extend(new.2.iter().cloned());
        new
    };
    let mut questions = api_questions(&items, lang);
    questions.extend(server_questions(shown.clone(), lang));
    let (seats, model) = ((&*readers.seats, 1), &readers.model);
    // What fails is left for the report. Once that counts on it, it is asked again here.
    for again in [false, true] {
        {
            let mut asked = lock(asked);
            asked.open.clone_from(&summaries);
            asked.failed = Some(ended("report.ended.unanswered", ""));
        }
        let models = (0..readers.agents).map(|_| model()).collect();
        let (mut made, unanswered) = std::thread::scope(|scope| {
            let made = scope.spawn(|| {
                summarize_together(lang, NO_LIMIT, &summaries, models, seats, stop, &|_| ())
            });
            let agents = readers.agents;
            let unanswered =
                crate::scan_analysts::ask(questions, agents, seats, model, stop, answers);
            let broke = |_| Outcome {
                failed: Some(ended("report.ended.broke", "")),
                ..Outcome::default()
            };
            (made.join().unwrap_or_else(broke), unanswered)
        });
        if let Some(store) = &readers.store {
            let now = crate::app::now_ms();
            let _ = store.save(&summaries, &made.summaries, lang, &prompt_version(), now);
        }
        let stopped = stop.load(Ordering::Relaxed);
        let mut asked = lock(asked);
        summaries.retain(|item| !made.summaries.contains_key(&item.key));
        asked.failed = made.failed.take();
        made.asked = made.summaries.len();
        asked.outcome.add(made);
        if !asked.counted_on {
            asked.open.clear();
            asked.summaries.retain(|item| !summaries.contains(item));
            if stopped || !unanswered.is_empty() {
                asked.items.retain(|item| !items.contains(item));
                asked.answers.retain(|answer| !shown.contains(answer));
            }
            return;
        }
        asked.open.clone_from(&summaries);
        if again || stopped || summaries.is_empty() && unanswered.is_empty() {
            return;
        }
        questions = unanswered;
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::scan_summary::{Answer, BATCH};

    /// Answers a question for summaries with one for each line, and any other with nothing.
    /// Fails for a line with `fails` in it, and keeps the lines it read.
    struct Reads(&'static str, Arc<Mutex<Vec<String>>>);

    impl Model for Reads {
        fn ask(&mut self, prompt: &str, _: Duration, _: &AtomicBool) -> Result<Answer, String> {
            let list = ["\nEndpoints:\n", "\nItems:\n"]
                .iter()
                .find_map(|head| prompt.split_once(head))
                .map_or("", |(_, list)| list);
            if !self.0.is_empty() && list.contains(self.0) {
                return Err("limit".to_owned());
            }
            let who = who(prompt);
            let lines: Vec<(&str, &str)> = list
                .lines()
                .filter_map(|line| line.split_once(". "))
                .collect();
            let read = lines.iter().map(|(_, line)| format!("{who} {line}"));
            lock(&self.1).extend(read);
            let made = lines.iter().map(
                |(id, _)| serde_json::json!({"id": id.parse::<u32>().unwrap_or(0), "purpose": "Does it.", "detail": "-"}),
            );
            let text = match who {
                "summary" => serde_json::Value::from_iter(made).to_string(),
                _ => "[]".to_owned(),
            };
            Ok(Answer {
                text,
                tokens: 5,
                model: None,
            })
        }
    }

    fn who(prompt: &str) -> &'static str {
        if prompt.contains("short summaries") {
            "summary"
        } else {
            "analyst"
        }
    }

    /// [`Reads`], but the first `times` sessions of the summaries fail and as many of the
    /// analyst, each after the report took the rest.
    struct FailsLate {
        times: usize,
        report: Arc<Ahead>,
        items: Vec<Item>,
        tried: Arc<Mutex<Vec<&'static str>>>,
    }

    impl Model for FailsLate {
        fn ask(
            &mut self,
            prompt: &str,
            within: Duration,
            stop: &AtomicBool,
        ) -> Result<Answer, String> {
            let (left, _, summaries) = self.report.rest(7, &self.items, &[]);
            assert_eq!((left, summaries), (vec![], vec![]));
            let before = {
                let mut tried = lock(&self.tried);
                tried.push(who(prompt));
                tried.iter().filter(|one| **one == who(prompt)).count() - 1
            };
            if before < self.times {
                return Err("limit".to_owned());
            }
            Reads("", Arc::default()).ask(prompt, within, stop)
        }
    }

    /// What [`FailsLate`] was asked, and the line and the answers that came of it.
    fn fails_late(times: usize) -> (Vec<&'static str>, String, usize) {
        let items = [item("/a", "GET /a"), item("/b", "GET /b")];
        let report = Arc::new(Ahead {
            scan: Some(7),
            ..Ahead::default()
        });
        let tried: Arc<Mutex<Vec<&str>>> = Arc::default();
        let readers = Readers {
            lang: Lang::En,
            agents: 2,
            seats: Arc::default(),
            model: || FailsLate {
                times,
                report: report.clone(),
                items: items.to_vec(),
                tried: tried.clone(),
            },
            store: None,
        };
        let (stop, answers) = (AtomicBool::new(false), Mutex::default());
        ask(&report.asked, &items, &[], &readers, &stop, &answers);
        let mut tried = lock(&tried).clone();
        tried.sort_unstable();
        let answered = lock(&answers).answered;
        (tried, report.outcome(7).log_line(), answered)
    }

    fn item(path: &str, line: &str) -> Item {
        let key = crate::scan_summary::key("a.test", "GET", path);
        Item {
            key,
            line: line.to_owned(),
            earlier: false,
            names: Default::default(),
        }
    }

    fn read_ahead(asked: &Mutex<Asked>, items: &[Item], fails: &'static str) -> Vec<String> {
        let read: Arc<Mutex<Vec<String>>> = Arc::default();
        let (seen, answers) = (read.clone(), Mutex::default());
        let readers = Readers {
            lang: Lang::En,
            agents: 2,
            seats: Arc::default(),
            model: move || Reads(fails, seen.clone()),
            store: None,
        };
        ask(
            asked,
            items,
            &[],
            &readers,
            &AtomicBool::new(false),
            &answers,
        );
        let mut read = lock(&read).clone();
        read.sort();
        read
    }

    fn rest_of(asked: Asked, items: &[Item]) -> [usize; 2] {
        let ahead = Ahead {
            scan: Some(7),
            asked: Arc::new(Mutex::new(asked)),
            ..Ahead::default()
        };
        // Another scan has nothing asked.
        assert_eq!(ahead.rest(8, items, &[]).0.len(), items.len());
        let (analyst, _, summaries) = ahead.rest(7, items, &[]);
        [analyst.len(), summaries.len()]
    }

    #[test]
    fn a_page_that_a_script_loaded_is_no_endpoint() {
        let row = |url: &str, body: &str| StoredRequest {
            method: "GET".to_owned(),
            url: format!("https://a.test{url}"),
            response_body: Some(body.to_owned()),
            ..StoredRequest::default()
        };
        let document = "<!doctype html><html><title>x</title>";
        let captured = [
            row("/orders?page=2", document),
            row("/orders/7", document),
            row("/orders/7/parts", "<li>one</li>"),
            // Nobody opened it as a page.
            row("/help", document),
        ];
        let paths = ["/orders", "/orders/:id", "/orders/:id/parts", "/help"];
        let ep = |path: &str| ApiEndpoint {
            origin: "https://a.test".to_owned(),
            path: path.to_owned(),
            method: "GET".to_owned(),
            ..ApiEndpoint::default()
        };
        let mut map: Vec<ApiEndpoint> = paths.map(ep).into();
        let pages = ["/orders", "/orders/9", "/orders/7/parts"];
        let pages = pages.map(|path| format!("https://a.test{path}"));
        leave_out_pages(&pages, &captured, &mut map, &mut []);
        let left: Vec<&str> = map.iter().map(|ep| ep.path.as_str()).collect();
        assert_eq!(left, ["/orders/:id/parts", "/help"]);
    }

    #[test]
    fn only_what_says_that_it_is_a_batch_is_split() {
        const DONE: &str = r#"[{"result":{"n":1}},{"error":{"code":4}}]"#;
        const ITEMS: &str = r#"[{"id":"bitcoin"},{"id":"ethereum"}]"#;
        let both = |before: &str, names: [&str; 2]| names.map(|name| format!("{before}{name}"));
        for (url, answer, split) in [
            // Several items in one address, also with one of them called alone, and with the word.
            ("/v1/coins/bitcoin,ethereum", ITEMS, None),
            ("/v1/coins/bitcoin,ethereum?batch=1", ITEMS, None),
            ("/files/a.txt,b.txt", "text", None),
            (
                "/api/trpc/user.count,post.list?batch=1&input=%7B%7D",
                "[]",
                Some(both("/api/trpc/", ["user.count", "post.list"])),
            ),
            (
                "/api/trpc/count,list?batch=1&input=%7B%220%22%3A1%7D",
                "[]",
                Some(both("/api/trpc/", ["count", "list"])),
            ),
            (
                "/rpc/count,list",
                DONE,
                Some(both("/rpc/", ["count", "list"])),
            ),
        ] {
            let mut captured = vec![StoredRequest {
                method: "GET".to_owned(),
                url: format!("https://a.test{url}"),
                response_body: Some(answer.to_owned()),
                ..StoredRequest::default()
            }];
            let path = url.split('?').next().unwrap();
            let (before, last) = path.rsplit_once('/').unwrap();
            let alone = format!("{before}/{}", last.split(',').next().unwrap());
            let ep = |path: &str| ApiEndpoint {
                key: format!("GET https://a.test{path}"),
                origin: "https://a.test".to_owned(),
                path: path.to_owned(),
                method: "GET".to_owned(),
                count: 1,
                ..ApiEndpoint::default()
            };
            let mut map = vec![ep(&alone), ep(path)];
            split_batches(&mut captured, &mut map, &mut []);
            let paths: Vec<&str> = map.iter().map(|ep| ep.path.as_str()).collect();
            match &split {
                Some(both) => assert_eq!(paths, both.each_ref().map(String::as_str), "{url}"),
                None => assert_eq!(paths, [alone.as_str(), path], "{url}"),
            }
            assert_eq!(captured.len(), if split.is_some() { 2 } else { 1 }, "{url}");
            // Each has its own part of the answer.
            if answer == DONE {
                let own = captured
                    .iter()
                    .map(|row| row.response_body.as_deref().unwrap());
                let own: Vec<&str> = own.collect();
                assert_eq!(own, [r#"{"result":{"n":1}}"#, r#"{"error":{"code":4}}"#]);
            }
        }
    }

    /// From the calls of a scan to the report, its notes and what the agents read: a name that a
    /// script writes out is told, and of the others only how many there are.
    #[test]
    fn a_row_that_stands_for_names_says_so_and_calls_of_their_own_stay() {
        const SITE: &str = "https://a.test";
        let post = r#"{"title":"x","body":"y","likes":3}"#;
        let report = r#"{"total":7,"rows":[{"day":"x","n":2}]}"#;
        let routes = r#"{"invites.show":{"uri":"v1/invites/{invite}","methods":["GET"]},
            "users.show":{"uri":"v1/users/{user}","methods":["GET"]}}"#;
        let listed = r#"[{"code":"qhzkwmbvtrnpxlcd"},{"code":"Ab3defghJklmnop9qrst"},
            {"code":"inv_Qhzkwmbvtrnp"}]"#;
        let script = r#"load(`/v1/invites/${token}`);load("/v1/articles/2031-review")"#;
        // An answer that a script tag asks for is no script.
        let answer = r#"cb({"next":"/v1/users/kim-minsu"})"#;
        let private = [
            "invites/qhzkwmbvtrnpxlcd",
            "invites/Ab3defghJklmnop9qrst",
            "invites/inv_Qhzkwmbvtrnp",
            "users/kim-minsu",
            "users/john1985",
        ];
        let posts: Vec<String> = (0..12)
            .map(|n| format!("post-about-{}", (b'a' + n) as char))
            .collect();
        let mut calls: Vec<(String, &str)> = vec![
            ("/v1/articles/7".to_owned(), post),
            ("/v1/reports/7".to_owned(), report),
            ("/v1/reports/daily".to_owned(), report),
            ("/v1/reports/weekly".to_owned(), report),
            ("/v1/articles/2031-review".to_owned(), post),
            ("/boot".to_owned(), routes),
            ("/v1/invites".to_owned(), listed),
        ];
        calls.extend(private.map(|path| (format!("/v1/{path}"), "{}")));
        calls.extend(
            posts
                .iter()
                .map(|name| (format!("/v1/articles/{name}"), post)),
        );
        let row = |n: usize, path: &str, body: &str, kind: &str, mime: &str| StoredRequest {
            request_id: n.to_string(),
            method: "GET".to_owned(),
            url: format!("{SITE}{path}"),
            tab_id: Some(7),
            started_at: 200 + n as u64,
            completed_at: Some(300),
            resource_type: kind.to_owned(),
            status: Some(200),
            mime_type: Some(mime.to_owned()),
            response_body: Some(body.to_owned()),
            ..StoredRequest::default()
        };
        let live = calls.iter().enumerate();
        let live = live.map(|(n, (path, body))| row(n, path, body, "Fetch", "application/json"));
        let live = live.chain([
            row(90, "/app.js", script, "Script", "text/javascript"),
            row(91, "/next?callback=cb", answer, "Script", "text/javascript"),
        ]);
        let live: Vec<Arc<StoredRequest>> = live.map(Arc::new).collect();
        let map = calls.iter().map(|(path, _)| {
            let path = template_path(path);
            ApiEndpoint {
                key: format!("GET {SITE}{path}"),
                origin: SITE.to_owned(),
                method: "GET".to_owned(),
                count: 1,
                statuses: vec![200],
                last_seen: 300,
                path,
                ..ApiEndpoint::default()
            }
        });
        let sources = Sources {
            target: format!("{SITE}/"),
            since: 100,
            live,
            kept: KeptCalls::default(),
            tabs: HashSet::from([7]),
            calls: SiteCalls::default(),
            map: map.collect(),
            shelf: Vec::new(),
            pages: Vec::new(),
        };
        let rows = sources.read();
        let mut paths: Vec<&str> = rows.input.endpoints.iter().map(|row| &*row.path).collect();
        paths.sort_unstable();
        assert_eq!(
            paths,
            [
                "/boot",
                "/v1/articles/{id0}",
                "/v1/invites",
                "/v1/invites/{id0}",
                "/v1/reports/daily",
                "/v1/reports/weekly",
                "/v1/reports/{id0}",
                "/v1/users/{id0}"
            ]
        );
        let names = private.map(|path| path.split_once('/').unwrap().1);
        let names: Vec<&str> = names
            .into_iter()
            .chain(posts.iter().map(|post| &**post))
            .collect();
        let no_value = |text: &str| {
            let shown = names.iter().filter(|name| text.contains(**name));
            assert_eq!(shown.collect::<Vec<_>>(), [&""; 0], "{text}");
        };
        let mut told: Vec<String> = rows.items.iter().map(Item::told).collect();
        no_value(&told.join("\n"));
        told.retain(|line| line.contains("stands for"));
        told.sort_unstable();
        let expected = [
            (
                "GET /v1/articles/{id0}",
                "stands for: 2031-review and 12 more",
            ),
            ("GET /v1/invites/{id0}", "names it stands for: 3"),
            ("GET /v1/users/{id0}", "names it stands for: 2"),
        ];
        assert_eq!(told.len(), expected.len(), "{told:?}");
        for (line, (row, note)) in told.iter().zip(expected) {
            let note = format!(" | {note}");
            assert!(line.starts_with(row) && line.ends_with(&note), "{line}");
        }
        for lang in [Lang::En, Lang::Ko] {
            let note = lang.t("apiScan.params.standsForMore");
            let note = note.replace("{names}", "2031-review").replace("{n}", "12");
            let count = lang.t("apiScan.params.standsForCount").replace("{n}", "3");
            let mut tables = crate::scan_params::endpoint_tables(&rows.hosts, &rows.captured, lang);
            crate::scan_params::note_names(&mut tables, &rows.hosts, &rows.names, lang);
            let text = crate::scan_params::markdown(&rows.hosts, &tables, &Vec::new(), lang);
            assert_eq!(text.matches(&note).count(), 1, "{text}");
            assert_eq!(text.matches(&count).count(), 1, "{text}");
            no_value(&text);
            // The HTML report draws the same line, first on the card of the row.
            let mut endpoints = rows.input.endpoints.clone();
            crate::scan_params::attach(&mut endpoints, &rows.hosts, &tables);
            let noted = endpoints.iter();
            let noted = noted.filter(|row| row.params.iter().any(|table| table.caption == note));
            let noted: Vec<(&str, bool)> = noted
                .map(|row| (&*row.path, row.params[0].caption == note))
                .collect();
            assert_eq!(noted, [("/v1/articles/{id0}", true)]);
            let html = rever_scan_report::render(&ReportInput {
                endpoints,
                ..rows.input.clone()
            });
            assert_eq!(html.matches(&note).count(), 1);
            no_value(&html);
        }
    }

    #[test]
    fn a_route_that_the_site_declares_folds_the_names_of_its_items() {
        let row = |url: &str, body: &str| StoredRequest {
            method: "GET".to_owned(),
            url: format!("https://a.test{url}"),
            response_body: Some(body.to_owned()),
            ..StoredRequest::default()
        };
        let table = r#"{"things.show":{"uri":"api/things/{thing}","methods":["GET"]}}"#;
        let script = StoredRequest {
            resource_type: "Script".to_owned(),
            ..row(
                "/a.js",
                r#"load("/api/things/mine");load("/api/things/"+name)"#,
            )
        };
        let mut captured = [
            row("/boot", table),
            row("/api/things/blue?full=1", "{}"),
            row("/api/things/red", "{}"),
            script,
        ];
        let ep = |path: &str, status: u16| ApiEndpoint {
            key: format!("GET https://a.test{path}"),
            origin: "https://a.test".to_owned(),
            path: path.to_owned(),
            method: "GET".to_owned(),
            count: 2,
            statuses: vec![status],
            ..ApiEndpoint::default()
        };
        let mut map = vec![
            ep("/api/things/blue", 200),
            ep("/api/things/red", 404),
            ep("/api/things", 200),
            // A script spells it out: it is no item.
            ep("/api/things/mine", 200),
            // A code is one also where no captured row has it: a file, or an old row.
            ep("/api/parcels/QX204/label", 200),
        ];
        let mut pages = ["https://a.test/parcels/QX204".to_owned()];
        fold_declared(
            "https://a.test/",
            &mut captured,
            &mut map,
            &mut [],
            &mut pages,
        );
        assert_eq!(captured[1].url, "https://a.test/api/things/:id?full=1");
        assert_eq!(pages, ["https://a.test/parcels/:id"]);
        let rows = map
            .iter()
            .map(|ep| (&*ep.path, ep.count, ep.statuses.clone()));
        assert_eq!(
            rows.collect::<Vec<_>>(),
            [
                ("/api/things/:id", 4, vec![200, 404]),
                ("/api/things", 2, vec![200]),
                ("/api/things/mine", 2, vec![200]),
                ("/api/parcels/:id/label", 2, vec![200])
            ]
        );
    }

    #[test]
    fn the_report_asks_only_about_what_is_new_or_changed_since() {
        let asked = Mutex::default();
        let first = [item("/a", "GET /a"), item("/b", "GET /b")];
        let read = read_ahead(&asked, &first, "");
        assert_eq!(
            read,
            [
                "analyst GET a.test/a",
                "analyst GET a.test/b",
                "summary GET /a",
                "summary GET /b"
            ]
        );
        // One answered with another status since, and one is new.
        let second = [
            item("/a", "GET /a"),
            item("/b", "GET /b | status: 404"),
            item("/c", "GET /c"),
        ];
        let read = read_ahead(&asked, &second, "");
        assert_eq!(read.len(), 4);
        assert!(!read.iter().any(|line| line.ends_with("/a")), "{read:?}");
        let asked = asked.into_inner().unwrap();
        assert_eq!((asked.outcome.summaries.len(), asked.outcome.calls), (3, 2));
        assert_eq!(rest_of(asked, &second), [0, 0]);
    }

    #[test]
    fn what_had_no_answer_is_left_for_the_report() {
        let asked = Mutex::default();
        let items: Vec<Item> = (0..BATCH + 1)
            .map(|n| item(&format!("/n{n}"), &format!("GET /n{n}.")))
            .collect();
        // The second batch of summaries fails, and so does a session of the analyst.
        read_ahead(&asked, &items, "GET /n40.");
        let asked = asked.into_inner().unwrap();
        assert_eq!(asked.outcome.failed, None);
        assert_eq!(rest_of(asked, &items), [BATCH + 1, 1]);
    }

    #[test]
    fn what_fails_once_the_report_took_the_rest_is_asked_again() {
        let (tried, line, answered) = fails_late(1);
        assert_eq!(tried, ["analyst", "analyst", "summary", "summary"]);
        assert_eq!(answered, 1);
        assert_eq!(
            line,
            "Summarized 2 of 2 endpoint(s) in 2 call(s) and 5 tokens"
        );
    }

    #[test]
    fn what_fails_again_is_named_with_its_reason() {
        let (tried, line, answered) = fails_late(9);
        assert_eq!(tried, ["analyst", "analyst", "summary", "summary"]);
        assert_eq!(answered, 0);
        assert_eq!(
            line,
            "Summarized 0 of 2 endpoint(s) in 2 call(s) and 0 tokens. Summaries stopped: \
             limit. The report is written without the rest"
        );
    }

    #[test]
    fn readers_the_report_was_faster_than_ask_nothing() {
        let items = [item("/a", "GET /a")];
        let ahead = Ahead {
            scan: Some(7),
            ..Ahead::default()
        };
        assert_eq!(ahead.rest(7, &items, &[]).2.len(), 1);
        assert_eq!(read_ahead(&ahead.asked, &items, ""), [""; 0]);
        assert_eq!(ahead.outcome(7), Outcome::default());
    }
}
