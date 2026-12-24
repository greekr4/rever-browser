//! What the explore workers of one API scan share: the pages they visit, the
//! elements they press and the endpoints a press set off. Two workers that open
//! the same document or press the same button learn it here instead of doing the
//! work twice.
//!
//! It also keeps which controls each page showed ([`ExploreLedger::saw`]), so that
//! [`ExploreLedger::open_leads`] can name what nobody used: a form that was never sent
//! and a control that was never pressed.
//!
//! The ledger holds keys and small records only and every table is capped, so its size
//! has a bound however large the site is. The caller shares one ledger
//! between workers behind a lock; each claim checks and records in one call, so
//! two workers asking at the same moment cannot both win.
//!
//! It lives in this crate because the browser tools claim before they act, and
//! the app crate that runs the scan already depends on this one.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::{Duration, Instant};

use rever_analysis::endpoint_template::template_path;
use url::{Url, form_urlencoded};

/// Pages one ledger knows at most. A page past it is refused, not tracked.
pub const PAGE_CAP: usize = 500;
/// Actions recorded per page at most. One worker takes 12, so this is reached only
/// when a page is explored more than five times.
pub const ACTIONS_PER_PAGE: usize = 64;
/// Bytes of an element label kept in an action key.
pub const LABEL_BYTES: usize = 80;
/// Endpoint keys kept per action.
pub const ENDPOINTS_PER_ACTION: usize = 8;
/// How long a claimed action without a result holds off other workers. A worker cut
/// off between its claim and its result leaves such a claim behind.
pub const CLAIM_TIMEOUT: Duration = Duration::from_secs(30);

/// Controls remembered per page at most.
const CONTROLS_PER_PAGE: usize = 150;
/// Characters of a label kept for a lead: its role and as much of the name as a snapshot
/// prints (80).
const SHOWN_CHARS: usize = 100;
/// Controls in one lead at most: as many as a second look may try without a result.
pub const CONTROLS_PER_LEAD: usize = 6;
/// A control on this many pages is part of the site's menu: one press anywhere is enough.
const MENU_PAGES: usize = 3;

/// A worker, named by the scan tab it drives.
pub type Worker = usize;

/// What makes two addresses the same page: scheme, host and port, the path with its
/// id-like segments folded (`/product/12` and `/product/13` are one page) and its
/// trailing slash dropped, the sorted names of the query (values dropped) and a hash
/// route (`#/orders` or `#!/cart`), folded the same way. A plain anchor (`#archive`)
/// and an empty route (`#/`) are dropped. `None` for anything but an http(s) URL.
///
/// Query values are dropped on purpose: they carry ids, search terms and tokens, so
/// keeping them would let one paged list fill [`PAGE_CAP`] and put secrets in the
/// scan log. Screens that differ only by a query value are explored once.
pub fn page_key(url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?;
    let port = parsed.port_or_known_default()?;
    let query = query_names(parsed.query_pairs());
    let route = match parsed.fragment() {
        Some(route) if route.starts_with('/') => hash_route("#", route),
        Some(route) => route
            .strip_prefix('!')
            .map_or_else(String::new, |route| hash_route("#!", route)),
        None => String::new(),
    };
    Some(format!(
        "{}://{host}:{port}{}{query}{route}",
        parsed.scheme(),
        path_shape(parsed.path())
    ))
}

/// `path` with its trailing slash dropped and its id-like segments folded.
fn path_shape(path: &str) -> String {
    let path = path.trim_end_matches('/');
    template_path(if path.is_empty() { "/" } else { path })
}

/// `?a&b`: the sorted names of a query, each once. Empty without a name.
fn query_names<'a>(pairs: impl Iterator<Item = (Cow<'a, str>, Cow<'a, str>)>) -> String {
    let mut names: Vec<String> = pairs.map(|(name, _)| name.into_owned()).collect();
    names.sort();
    names.dedup();
    if names.is_empty() {
        String::new()
    } else {
        format!("?{}", names.join("&"))
    }
}

/// A hash route after its `mark` (`#` or `#!`), shaped like a path and its query.
/// Empty for the root route, which is the page itself.
fn hash_route(mark: &str, route: &str) -> String {
    let (path, query) = route.split_once('?').unwrap_or((route, ""));
    let path = path_shape(path);
    let query = query_names(form_urlencoded::parse(query.as_bytes()));
    if path == "/" && query.is_empty() {
        return String::new();
    }
    format!("{mark}{path}{query}")
}

/// The key of pressing `label` (an element's role and accessible name, as
/// `ui_crawl::parse_actionable` gives it) on the page `page` ([`page_key`]). A label
/// longer than [`LABEL_BYTES`] is cut there and a hash of the whole label keeps two
/// that differ only after the cut apart.
pub fn action_key(page: &str, label: &str) -> String {
    format!("{page} {}", label_key(label))
}

/// The label part of [`action_key`].
fn label_key(label: &str) -> Cow<'_, str> {
    let kept = cut_to(label, LABEL_BYTES);
    if kept.len() == label.len() {
        return Cow::Borrowed(label);
    }
    let mut hasher = DefaultHasher::new();
    label.hash(&mut hasher);
    Cow::Owned(format!("{kept}~{:08x}", hasher.finish() as u32))
}

/// `METHOD origin/templated-path`: the key the API map counts an endpoint under
/// (`rever_analysis::endpoints::endpoint_key`). `None` for an unparsable URL.
pub fn endpoint_key(method: &str, url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    Some(format!(
        "{} {}{}",
        method.to_ascii_uppercase(),
        parsed.origin().ascii_serialization(),
        template_path(parsed.path())
    ))
}

/// `text` cut to at most `max` bytes, on a character boundary.
fn cut_to(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The first [`SHOWN_CHARS`] of `label`.
fn shown_part(label: &str) -> &str {
    let end = label.char_indices().nth(SHOWN_CHARS);
    end.map_or(label, |(at, _)| &label[..at])
}

/// Where a page is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageState {
    /// Known (a link pointed at it) and nobody has taken it yet.
    Waiting,
    Exploring(Worker),
    Done(Worker),
}

/// The answer to [`ExploreLedger::claim_page`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageClaim {
    Won,
    /// Another worker has it or had it.
    Taken(PageState),
    /// The ledger is at [`PAGE_CAP`]: the page is not tracked.
    Full,
}

/// How a press ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Pressed,
    /// The write fence held the request it set off.
    Held,
    Failed,
}

/// The answer to [`ExploreLedger::claim_action`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionClaim {
    Won,
    /// Another worker claimed it and has no result yet.
    Pressing {
        by: Worker,
    },
    /// Another worker pressed it: what came of it.
    Done {
        by: Worker,
        outcome: Outcome,
        endpoints: Vec<String>,
    },
    /// The page is at [`ACTIONS_PER_PAGE`] or the ledger holds actions for
    /// [`PAGE_CAP`] pages already: go ahead, nothing is recorded.
    Untracked,
}

#[derive(Debug)]
struct Action {
    worker: Worker,
    at: Instant,
    outcome: Option<Outcome>,
    endpoints: Vec<String>,
}

/// A control a snapshot showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Control {
    /// Its role and accessible name, as a press names it.
    pub label: String,
    /// The form or dialog it stands in: the line of the snapshot that opens it, and
    /// what the line says.
    pub form: Option<(usize, String)>,
}

/// Where a page keeps a control it showed, for [`ExploreLedger::used`].
pub type Place = usize;

/// What the ledger knows of a control on one page.
#[derive(Debug)]
struct Shown {
    /// Its label as the snapshot printed it, up to [`SHOWN_CHARS`].
    label: String,
    /// [`label_shape`] of the label.
    shape: String,
    /// Its form's place in [`Screen::forms`].
    form: Option<usize>,
    /// The press on the same page that came before the control first showed.
    after: Option<String>,
    /// A worker pressed it or filled it in.
    used: bool,
    /// What a worker did with it called the server.
    called: bool,
}

/// A form or a dialog of a page.
#[derive(Debug)]
struct Form {
    /// The [`label_shape`] of its line.
    says: String,
    /// It was given out as a lead.
    opened: bool,
}

/// The fields of one page that are filled in together.
struct Fields<'a> {
    /// Their form. `None` for fields without one around them.
    form: Option<usize>,
    fields: Vec<&'a Shown>,
    /// The controls beside them that can send them.
    ways: Vec<&'a Shown>,
    sent: bool,
    /// The key of a form that stands on every page, like a sign up in the footer: one
    /// agent on any page is enough.
    site_wide: Option<String>,
}

/// The controls of one page, in the order they first showed.
#[derive(Debug, Default)]
struct Screen {
    /// An address that opens the page.
    url: String,
    shown: Vec<Shown>,
    forms: Vec<Form>,
    /// Pairs of forms that one snapshot showed side by side: they are never one form.
    apart: HashSet<(usize, usize)>,
}

impl Screen {
    /// The place in [`Self::forms`] of each form a snapshot shows, by its line. A form the
    /// page showed before is known by its fields: it is the one with most of them among
    /// those whose line says the same. Rows of a list, each a form with the same fields,
    /// are one form. A step of a form in steps shares no field with the step before, so it
    /// is a form of its own. A long form is seen in parts, so a snapshot can tell that two
    /// forms kept apart so far are one.
    fn place_forms(&mut self, controls: &[Control]) -> HashMap<usize, usize> {
        // What each line says, and the fields below it.
        let mut lines: BTreeMap<usize, (String, BTreeSet<String>)> = BTreeMap::new();
        for control in controls {
            let Some((line, says)) = &control.form else {
                continue;
            };
            let (_, fields) = lines
                .entry(*line)
                .or_insert_with(|| (label_shape(says), BTreeSet::new()));
            if is_field(&control.label) {
                fields.insert(label_shape(&control.label));
            }
        }
        let mut given: Vec<(usize, &(String, BTreeSet<String>))> = Vec::new();
        let mut places = HashMap::new();
        for (line, form) in &lines {
            let same = given.iter().find(|(_, other)| *other == form);
            let place = match same {
                Some((place, _)) => *place,
                None => {
                    let known = (0..self.forms.len())
                        .filter(|place| given.iter().all(|(at, _)| at != place))
                        .filter_map(|place| Some((self.likeness(place, form)?, Reverse(place))))
                        .max();
                    let place = match known {
                        Some((_, Reverse(place))) => place,
                        None => {
                            self.forms.push(Form {
                                says: form.0.clone(),
                                opened: false,
                            });
                            self.forms.len() - 1
                        }
                    };
                    given.push((place, form));
                    place
                }
            };
            places.insert(*line, place);
        }
        for (at, (one, _)) in given.iter().enumerate() {
            let others = given[at + 1..].iter();
            self.apart
                .extend(others.map(|(other, _)| pair(*one, *other)));
        }
        for (place, form) in given {
            for part in 0..self.forms.len() {
                let shares = |(shared, _): (usize, _)| shared > 0;
                if part != place
                    && !self.apart.contains(&pair(part, place))
                    && self.likeness(part, form).is_some_and(shares)
                {
                    self.merge(part, place);
                }
            }
        }
        places
    }

    /// How much the form at `place` is like the one a snapshot shows: the fields they
    /// share, and the fewer others it has the better. `None` when it is another one.
    fn likeness(
        &self,
        place: usize,
        (says, fields): &(String, BTreeSet<String>),
    ) -> Option<(usize, Reverse<usize>)> {
        if self.forms[place].says != *says {
            return None;
        }
        let own: HashSet<&str> = self
            .shown
            .iter()
            .filter(|s| s.form == Some(place) && is_field(&s.label))
            .map(|s| s.shape.as_str())
            .collect();
        let shared = own.iter().filter(|shape| fields.contains(**shape)).count();
        let others = own.len() - shared;
        (shared > 0 || (fields.is_empty() && others == 0)).then_some((shared, Reverse(others)))
    }

    /// The form at `part` is a part of the one at `into`.
    fn merge(&mut self, part: usize, into: usize) {
        let own = |place: usize| if place == part { into } else { place };
        for shown in &mut self.shown {
            shown.form = shown.form.map(own);
        }
        self.forms[into].opened |= self.forms[part].opened;
        self.apart = self
            .apart
            .iter()
            .map(|(a, b)| pair(own(*a), own(*b)))
            .collect();
    }

    /// The place of the control `label` in `form`, new or known. `None` once the page has
    /// [`CONTROLS_PER_PAGE`].
    fn place(&mut self, label: &str, form: Option<usize>, after: Option<&str>) -> Option<Place> {
        let shape = label_shape(label);
        let known = self
            .shown
            .iter()
            .position(|s| s.form == form && s.shape == shape);
        if known.is_some() || self.shown.len() >= CONTROLS_PER_PAGE {
            return known;
        }
        self.shown.push(Shown {
            label: shown_part(label).to_owned(),
            shape,
            form,
            after: after.map(|label| shown_part(label).to_owned()),
            used: false,
            called: false,
        });
        Some(self.shown.len() - 1)
    }

    /// What the line of `form` says. Empty for the page itself.
    fn says(&self, form: Option<usize>) -> &str {
        form.map_or("", |form| &self.forms[form].says)
    }

    /// The fields of the page, form by form. `everywhere` tells a field that stands on
    /// every page, by what its form says and its shape.
    fn fillable(&self, everywhere: impl Fn(&str, &str) -> bool) -> Vec<Fields<'_>> {
        let mut met = HashSet::new();
        let forms = self.shown.iter().map(|s| s.form);
        forms
            .filter(|form| met.insert(*form))
            .filter_map(|form| {
                let says = self.says(form);
                let inside: Vec<&Shown> = self.shown.iter().filter(|s| s.form == form).collect();
                let mut shapes = HashSet::new();
                let mut fields: Vec<&Shown> = inside
                    .iter()
                    .copied()
                    .filter(|s| is_field(&s.label) && shapes.insert(&s.shape))
                    .collect();
                let first = fields.first()?;
                let site_wide = fields
                    .iter()
                    .all(|s| everywhere(says, &s.shape))
                    .then(|| format!("form {says} {}", first.shape));
                let ways: Vec<&Shown> = inside.into_iter().filter(|s| can_send(&s.label)).collect();
                let sent = if form.is_some() {
                    ways.iter().any(|s| s.called || self.uncovered(s))
                } else {
                    // Nothing says which control sends fields without a form around them.
                    if site_wide.is_none() {
                        fields.retain(|s| !everywhere(says, &s.shape));
                    }
                    fields.iter().any(|s| s.used)
                };
                Some(Fields {
                    form,
                    fields,
                    ways,
                    sent,
                    site_wide,
                })
            })
            .collect()
    }

    /// Whether a press of the control showed others, like the next step of a form.
    fn uncovered(&self, control: &Shown) -> bool {
        let after = |s: &Shown| s.after.as_deref().map(label_shape);
        control.used
            && self
                .shown
                .iter()
                .any(|s| after(s).as_ref() == Some(&control.shape))
    }
}

/// The two forms in one order.
fn pair(a: usize, b: usize) -> (usize, usize) {
    (a.min(b), a.max(b))
}

/// Something the workers saw on a page and did not use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lead {
    /// An address that opens the page.
    pub url: String,
    pub kind: LeadKind,
    /// The labels of the form's fields, or of the controls nobody pressed.
    pub controls: Vec<String>,
    /// The press after which the first of them showed. `None` when the page shows it
    /// as it opens.
    pub after: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeadKind {
    /// A form nobody sent.
    Form,
    /// Controls nobody pressed.
    Controls,
}

/// The shared record of one exploring scan. See the module comment.
#[derive(Debug, Default)]
pub struct ExploreLedger {
    pages: HashMap<String, PageState>,
    actions: HashMap<String, Action>,
    /// Actions recorded per page key.
    per_page: HashMap<String, usize>,
    /// For a label pressed with a result: the first page it was pressed on. Bounded
    /// by the actions, so by their caps.
    pressed_on: HashMap<String, String>,
    /// The pages any worker recorded a press on.
    worked: HashSet<String>,
    /// What each page showed, by page key.
    screens: HashMap<String, Screen>,
    /// The page keys in the order they were first seen.
    screen_order: Vec<String>,
    /// The leads given out, by key: each goes out once. A form keeps it on itself.
    opened: HashSet<String>,
}

impl ExploreLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pages the ledger knows.
    pub fn pages(&self) -> usize {
        self.pages.len()
    }

    /// Where the page `key` is, when the ledger knows it.
    pub fn page(&self, key: &str) -> Option<PageState> {
        self.pages.get(key).copied()
    }

    /// Learn of the page `key` without taking it. False when it was known already or
    /// the ledger is full.
    pub fn add_page(&mut self, key: &str) -> bool {
        if self.pages.contains_key(key) || self.pages.len() >= PAGE_CAP {
            return false;
        }
        self.pages.insert(key.to_owned(), PageState::Waiting);
        true
    }

    /// Take the page `key` for `worker`. A worker may always come back to its own page.
    pub fn claim_page(&mut self, key: &str, worker: Worker) -> PageClaim {
        match self.pages.get(key).copied() {
            None if self.pages.len() >= PAGE_CAP => PageClaim::Full,
            None | Some(PageState::Waiting) => {
                self.pages
                    .insert(key.to_owned(), PageState::Exploring(worker));
                PageClaim::Won
            }
            Some(PageState::Exploring(by) | PageState::Done(by)) if by == worker => PageClaim::Won,
            Some(state) => PageClaim::Taken(state),
        }
    }

    /// The worker on the page `key` is done with it.
    pub fn finish_page(&mut self, key: &str, worker: Worker) {
        if let Some(state) = self.pages.get_mut(key)
            && *state == PageState::Exploring(worker)
        {
            *state = PageState::Done(worker);
        }
    }

    /// The worker ended. Each page it still holds goes to done when any worker
    /// recorded a press there and back to waiting when nobody did, so another
    /// worker explores it. Returns the pages that wait again.
    pub fn release_pages(&mut self, worker: Worker) -> Vec<String> {
        let mut waiting = Vec::new();
        for (key, state) in &mut self.pages {
            if *state != PageState::Exploring(worker) {
                continue;
            }
            if self.worked.contains(key) {
                *state = PageState::Done(worker);
            } else {
                *state = PageState::Waiting;
                waiting.push(key.clone());
            }
        }
        waiting
    }

    /// Claim pressing `label` on the page `page` ([`page_key`]) for `worker` at `now`.
    /// The worker that holds a claim wins it again. A claim with no result for
    /// [`CLAIM_TIMEOUT`] goes to whoever asks next.
    pub fn claim_action(
        &mut self,
        page: &str,
        label: &str,
        worker: Worker,
        now: Instant,
    ) -> ActionClaim {
        let key = action_key(page, label);
        if let Some(action) = self.actions.get_mut(&key) {
            if action.worker == worker {
                return ActionClaim::Won;
            }
            return match action.outcome {
                Some(outcome) => ActionClaim::Done {
                    by: action.worker,
                    outcome,
                    endpoints: action.endpoints.clone(),
                },
                None if now.saturating_duration_since(action.at) < CLAIM_TIMEOUT => {
                    ActionClaim::Pressing { by: action.worker }
                }
                None => {
                    action.worker = worker;
                    action.at = now;
                    ActionClaim::Won
                }
            };
        }
        // Actions are kept for as many pages as the ledger holds, no more.
        if !self.per_page.contains_key(page) && self.per_page.len() >= PAGE_CAP {
            return ActionClaim::Untracked;
        }
        let count = self.per_page.entry(page.to_owned()).or_default();
        if *count >= ACTIONS_PER_PAGE {
            return ActionClaim::Untracked;
        }
        *count += 1;
        self.actions.insert(
            key,
            Action {
                worker,
                at: now,
                outcome: None,
                endpoints: Vec::new(),
            },
        );
        ActionClaim::Won
    }

    /// [`Self::claim_action`] for a worker that comes back to a page others explored: a
    /// press they made does not hold it off, and its own takes the place of theirs. One
    /// that is still going does.
    pub fn retake_action(
        &mut self,
        page: &str,
        label: &str,
        worker: Worker,
        now: Instant,
    ) -> ActionClaim {
        if let Some(action) = self.actions.get_mut(&action_key(page, label))
            && action.outcome.is_some()
        {
            (action.worker, action.at, action.outcome) = (worker, now, None);
            return ActionClaim::Won;
        }
        self.claim_action(page, label, worker, now)
    }

    /// A worker's snapshot of the page `page`, opened with `url`, showed `controls`.
    /// `after` is the worker's last press on the page. Returns the place of each control,
    /// for [`Self::used`].
    pub fn saw(
        &mut self,
        page: &str,
        url: &str,
        controls: &[Control],
        after: Option<&str>,
    ) -> Vec<Option<Place>> {
        if !self.screens.contains_key(page) {
            if self.screens.len() >= PAGE_CAP {
                return vec![None; controls.len()];
            }
            self.screen_order.push(page.to_owned());
        }
        let screen = self.screens.entry(page.to_owned()).or_default();
        if screen.url.is_empty() {
            screen.url = url.to_owned();
        }
        let forms = screen.place_forms(controls);
        controls
            .iter()
            .map(|control| {
                let line = control.form.as_ref().map(|(line, _)| line);
                let form = line.and_then(|line| forms.get(line).copied());
                screen.place(&control.label, form, after)
            })
            .collect()
    }

    /// A worker pressed the control at `place` of the page `page` or filled it in.
    /// `called`: that called the server.
    pub fn used(&mut self, page: &str, place: Place, called: bool) {
        let screen = self.screens.get_mut(page);
        if let Some(shown) = screen.and_then(|screen| screen.shown.get_mut(place)) {
            shown.used = true;
            shown.called |= called;
        }
    }

    /// What the workers saw and did not use, each given out once in a scan: first the
    /// forms nobody sent, then the controls nobody pressed, [`CONTROLS_PER_LEAD`] of a
    /// page in one lead. `never` names the controls no scan may press.
    ///
    /// A form is sent when a press in it called the server or showed the next step. A
    /// press that did neither ended at a wrong value or closed the form.
    ///
    /// Left out: links (the scan follows their addresses), a sign in form, a form that
    /// only a control of `never` sends, and a control of the site's menu ([`MENU_PAGES`])
    /// that was pressed on any page. A form on every page is given out once.
    pub fn open_leads(&mut self, never: impl Fn(&str) -> bool) -> Vec<Lead> {
        let mut pages_with: HashMap<&str, usize> = HashMap::new();
        let mut pages_with_field: HashMap<(&str, &str), usize> = HashMap::new();
        let mut used_anywhere: HashSet<&str> = HashSet::new();
        for screen in self.screens.values() {
            let shapes: HashSet<&str> = screen.shown.iter().map(|s| s.shape.as_str()).collect();
            for shape in shapes {
                *pages_with.entry(shape).or_default() += 1;
            }
            let fields = screen.shown.iter().filter(|s| is_field(&s.label));
            let fields: HashSet<(&str, &str)> = fields
                .map(|s| (screen.says(s.form), s.shape.as_str()))
                .collect();
            for field in fields {
                *pages_with_field.entry(field).or_default() += 1;
            }
            let used = screen.shown.iter().filter(|s| s.used);
            used_anywhere.extend(used.map(|s| s.shape.as_str()));
        }
        let is_menu = |shape: &str| pages_with.get(shape).is_some_and(|n| *n >= MENU_PAGES);
        // Forms of a few pages can have the same fields and still save different things.
        let pages = self.screens.len();
        let everywhere = |says: &str, shape: &str| {
            let on = pages_with_field.get(&(says, shape));
            on.is_some_and(|n| *n >= MENU_PAGES && 2 * n >= pages)
        };
        let sent_anywhere: HashSet<String> = self
            .screens
            .values()
            .flat_map(|screen| screen.fillable(everywhere))
            .filter(|form| form.sent)
            .filter_map(|form| form.site_wide)
            .collect();

        let mut opened: HashSet<String> = HashSet::new();
        let mut opened_forms: Vec<(String, usize)> = Vec::new();
        let (mut forms, mut controls) = (Vec::new(), Vec::new());
        for page in &self.screen_order {
            let Some(screen) = self.screens.get(page) else {
                continue;
            };
            // The forms whose controls are not the second look's.
            let mut kept_apart: HashSet<usize> = HashSet::new();
            for Fields {
                form,
                fields,
                ways,
                sent,
                site_wide,
            } in screen.fillable(everywhere)
            {
                // A form with a name and a password at most signs in.
                let signs_in =
                    fields.len() <= 2 && fields.iter().any(|s| names_a_password(&s.label));
                let refused = !ways.is_empty() && ways.iter().all(|s| never(&s.label));
                let sent = match &site_wide {
                    Some(key) => sent_anywhere.contains(key),
                    None => sent,
                };
                if sent && !signs_in && !refused {
                    continue;
                }
                kept_apart.extend(form);
                if signs_in || refused {
                    continue;
                }
                match (site_wide, form) {
                    (None, Some(form)) if screen.forms[form].opened => continue,
                    (None, Some(form)) => opened_forms.push((page.clone(), form)),
                    (key, _) => {
                        let key = key.unwrap_or_else(|| format!("fields {page}"));
                        if self.opened.contains(&key) || !opened.insert(key) {
                            continue;
                        }
                    }
                }
                forms.push(Lead {
                    url: screen.url.clone(),
                    kind: LeadKind::Form,
                    controls: fields.iter().map(|s| s.label.clone()).collect(),
                    after: fields.first().and_then(|first| first.after.clone()),
                });
            }
            let used = screen.shown.iter().filter(|s| s.used);
            let used: HashSet<&str> = used.map(|s| s.shape.as_str()).collect();
            let mut left: Vec<&Shown> = Vec::new();
            for shown in &screen.shown {
                let (label, shape) = (&shown.label, shown.shape.as_str());
                let menu = is_menu(shape);
                if !is_pressable(label)
                    || never(label)
                    || shown.form.is_some_and(|form| kept_apart.contains(&form))
                    || used.contains(shape)
                    || menu && used_anywhere.contains(shape)
                {
                    continue;
                }
                let key = if menu {
                    format!("control {shape}")
                } else {
                    format!("control {page} {shape}")
                };
                if !self.opened.contains(&key) && opened.insert(key) {
                    left.push(shown);
                }
            }
            // What one press uncovers is tried together.
            left.sort_by(|a, b| a.after.cmp(&b.after));
            controls.extend(
                left.chunk_by(|a, b| a.after == b.after)
                    .flat_map(|same| same.chunks(CONTROLS_PER_LEAD))
                    .map(|part| Lead {
                        url: screen.url.clone(),
                        kind: LeadKind::Controls,
                        controls: part.iter().map(|s| s.label.clone()).collect(),
                        after: part[0].after.clone(),
                    }),
            );
        }
        self.opened.extend(opened);
        for (page, form) in opened_forms {
            if let Some(screen) = self.screens.get_mut(&page) {
                screen.forms[form].opened = true;
            }
        }
        forms.append(&mut controls);
        forms
    }

    /// Give back a claim that came to nothing (the element was gone), so another
    /// worker may press it. Only the worker holding a claim without a result can.
    pub fn release_action(&mut self, page: &str, label: &str, worker: Worker) {
        let key = action_key(page, label);
        let held = self
            .actions
            .get(&key)
            .is_some_and(|action| action.worker == worker && action.outcome.is_none());
        if !held {
            return;
        }
        self.actions.remove(&key);
        if let Some(count) = self.per_page.get_mut(page) {
            *count = count.saturating_sub(1);
        }
    }

    /// Record how `worker`'s press of `label` ended and the endpoints it set off,
    /// at most [`ENDPOINTS_PER_ACTION`] of them, each once. Only the worker holding
    /// the claim can.
    pub fn record_action(
        &mut self,
        page: &str,
        label: &str,
        worker: Worker,
        outcome: Outcome,
        endpoints: &[String],
    ) {
        let Some(action) = self.actions.get_mut(&action_key(page, label)) else {
            return;
        };
        if action.worker != worker {
            return;
        }
        action.outcome = Some(outcome);
        action.endpoints.clear();
        for endpoint in endpoints {
            if action.endpoints.len() >= ENDPOINTS_PER_ACTION {
                break;
            }
            if !action.endpoints.contains(endpoint) {
                action.endpoints.push(endpoint.clone());
            }
        }
        self.worked.insert(page.to_owned());
        if outcome == Outcome::Pressed && !action.endpoints.is_empty() {
            self.pressed_on
                .entry(label_key(label).into_owned())
                .or_insert_with(|| page.to_owned());
        }
    }

    /// What other workers did with `label`, as a note for the snapshot line `worker`
    /// sees it on: a press on this page by another worker (done or still going), or
    /// else a press of the same label on another page. `None` when there is nothing
    /// to tell.
    pub fn mark(&self, page: &str, label: &str, worker: Worker, now: Instant) -> Option<String> {
        if let Some(action) = self.actions.get(&action_key(page, label)) {
            if action.worker == worker {
                return None;
            }
            return match action.outcome {
                Some(outcome) => Some(format!(
                    "(worker {} pressed: {})",
                    action.worker,
                    result_of(outcome, &action.endpoints)
                )),
                None if now.saturating_duration_since(action.at) < CLAIM_TIMEOUT => {
                    Some(format!("(worker {} pressing)", action.worker))
                }
                None => None,
            };
        }
        let other = self.pressed_on.get(label_key(label).as_ref())?;
        let action = self.actions.get(&action_key(other, label))?;
        Some(format!(
            "(pressed on {}: {})",
            path_of(other),
            result_of(Outcome::Pressed, &action.endpoints)
        ))
    }
}

/// The role a label starts with: `button` of `button "Save"`.
fn role_of(label: &str) -> &str {
    label.split(' ').next().unwrap_or(label)
}

/// A field a form is filled in with. A search box is no form: it is pressed.
pub(crate) fn is_field(label: &str) -> bool {
    matches!(
        role_of(label),
        "textbox" | "spinbutton" | "Date" | "DateTime" | "InputTime"
    )
}

/// Whether a press of the control can send the form around it. A control that sets a value
/// cannot, and a link mostly leads away: a form sent by one goes out once more.
fn can_send(label: &str) -> bool {
    !is_field(label)
        && !matches!(
            role_of(label),
            "checkbox"
                | "combobox"
                | "link"
                | "listbox"
                | "menuitemcheckbox"
                | "menuitemradio"
                | "option"
                | "radio"
                | "scroller"
                | "slider"
                | "switch"
        )
}

/// Whether a second look presses the control. A link's address is in the scan's queue.
fn is_pressable(label: &str) -> bool {
    !is_field(label) && !matches!(role_of(label), "link" | "option" | "scroller")
}

fn names_a_password(label: &str) -> bool {
    let label = label.to_lowercase();
    ["password", "passcode", "\u{be44}\u{bc00}\u{bc88}\u{d638}"]
        .iter()
        .any(|word| label.contains(word))
}

/// `label` with each number in it as one `#` and without the count of a repeated label
/// (`button "Edit" #2`): the rows of a list that differ in no more are one control.
/// Read from the first [`SHOWN_CHARS`].
fn label_shape(label: &str) -> String {
    let label = shown_part(label);
    let mut out = String::with_capacity(label.len());
    for c in label.chars() {
        if !c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('#') {
            out.push('#');
        }
    }
    if out.ends_with(" #") {
        out.truncate(out.len() - 2);
    }
    out
}

/// What the tool says instead of acting on `label` when `claim` went to another
/// worker. `None` when the caller may go ahead.
pub fn refusal(claim: &ActionClaim, label: &str) -> Option<String> {
    match claim {
        ActionClaim::Won | ActionClaim::Untracked => None,
        ActionClaim::Pressing { by } => Some(format!(
            "Skipped: worker {by} is pressing {label} on this page. Pick another element."
        )),
        ActionClaim::Done {
            by,
            outcome,
            endpoints,
        } => Some(format!(
            "Skipped: worker {by} already pressed {label} on this page ({}). Pick another element.",
            result_of(*outcome, endpoints)
        )),
    }
}

/// How a press ended, in a few words: the endpoints it called, without their origin.
fn result_of(outcome: Outcome, endpoints: &[String]) -> String {
    match outcome {
        Outcome::Held => "held by the fence".to_owned(),
        Outcome::Failed => "failed".to_owned(),
        Outcome::Pressed if endpoints.is_empty() => "no API call".to_owned(),
        Outcome::Pressed => endpoints
            .iter()
            .map(|endpoint| match endpoint.split_once(' ') {
                Some((method, url)) => format!("{method} {}", path_of(url)),
                None => endpoint.clone(),
            })
            .collect::<Vec<_>>()
            .join("; "),
    }
}

/// `http://h:80/a?b#/c` without its scheme, host and port: `/a?b#/c`.
fn path_of(key: &str) -> &str {
    let rest = key.split_once("://").map_or(key, |(_, rest)| rest);
    rest.find('/').map_or("/", |at| &rest[at..])
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "http://127.0.0.1:8120/";

    fn home() -> String {
        page_key(HOME).unwrap()
    }

    fn endpoints(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("GET http://h/api/{i}")).collect()
    }

    #[test]
    fn page_key_drops_a_plain_anchor() {
        assert_eq!(page_key("http://127.0.0.1:8120/#archive"), page_key(HOME));
    }

    #[test]
    fn page_key_keeps_hash_routes_apart() {
        let routes = ["http://h/#/orders", "http://h/#!/cart", "http://h/"].map(page_key);
        assert_eq!(
            routes,
            [
                Some("http://h:80/#/orders".to_owned()),
                Some("http://h:80/#!/cart".to_owned()),
                Some("http://h:80/".to_owned()),
            ]
        );
    }

    #[test]
    fn page_key_folds_ids_in_a_hash_route() {
        assert_eq!(
            page_key("http://h/#/orders/12"),
            page_key("http://h/#/orders/13")
        );
    }

    #[test]
    fn page_key_folds_ids_and_query_values() {
        assert_eq!(
            page_key("https://shop.test/product/12?b=2&a=1"),
            Some("https://shop.test:443/product/:id?a&b".to_owned())
        );
        assert_eq!(
            page_key("https://shop.test/product/13?a=9&b=1&a=3"),
            page_key("https://shop.test/product/12?b=2&a=1")
        );
    }

    #[test]
    fn page_key_treats_an_empty_hash_route_as_no_route() {
        let home = page_key("http://h/");
        assert_eq!(
            ["http://h/#/", "http://h/#!/", "http://h/#!"].map(page_key),
            [home.clone(), home.clone(), home]
        );
    }

    #[test]
    fn page_key_drops_a_trailing_slash() {
        assert_eq!(
            [page_key("http://h/orders/"), page_key("http://h/#/orders/")],
            [page_key("http://h/orders"), page_key("http://h/#/orders")]
        );
    }

    #[test]
    fn page_key_keeps_only_query_names_in_a_hash_route() {
        assert_eq!(
            page_key("http://h/#/orders?status=open&b=1"),
            Some("http://h:80/#/orders?b&status".to_owned())
        );
    }

    #[test]
    fn page_key_writes_the_default_port() {
        assert_eq!(page_key("http://h/"), page_key("http://h:80/"));
    }

    #[test]
    fn page_key_is_none_for_anything_but_http() {
        assert_eq!(
            ["about:blank", "file:///etc/hosts", "not a url"].map(page_key),
            [None, None, None]
        );
    }

    #[test]
    fn action_key_cuts_a_long_label_on_a_character_boundary() {
        let label = format!("button \"{}\"", "가".repeat(40));
        let key = action_key("p", &label);
        let (kept, _) = key.strip_prefix("p ").unwrap().rsplit_once('~').unwrap();
        assert!(
            kept.len() <= LABEL_BYTES && label.starts_with(kept),
            "{kept}"
        );
    }

    #[test]
    fn action_key_keeps_long_labels_that_differ_after_the_cut_apart() {
        let row = |end: &str| format!("link \"{}{end}\"", "x".repeat(LABEL_BYTES));
        assert_ne!(action_key("p", &row("1")), action_key("p", &row("2")));
    }

    #[test]
    fn endpoint_key_matches_the_api_map_key() {
        assert_eq!(
            endpoint_key("get", "http://127.0.0.1:8120/api/users/42?x=1"),
            Some("GET http://127.0.0.1:8120/api/users/:id".to_owned())
        );
    }

    #[test]
    fn a_waiting_page_goes_to_the_first_worker_that_claims_it() {
        let mut ledger = ExploreLedger::new();
        ledger.add_page(&home());
        assert_eq!(
            [ledger.claim_page(&home(), 1), ledger.claim_page(&home(), 2)],
            [PageClaim::Won, PageClaim::Taken(PageState::Exploring(1))]
        );
    }

    #[test]
    fn a_worker_may_return_to_its_own_page_after_finishing_it() {
        let mut ledger = ExploreLedger::new();
        ledger.claim_page(&home(), 1);
        ledger.finish_page(&home(), 1);
        assert_eq!(
            (ledger.claim_page(&home(), 1), ledger.page(&home())),
            (PageClaim::Won, Some(PageState::Done(1)))
        );
    }

    #[test]
    fn a_finished_page_is_taken_for_other_workers() {
        let mut ledger = ExploreLedger::new();
        ledger.claim_page(&home(), 1);
        ledger.finish_page(&home(), 1);
        assert_eq!(
            ledger.claim_page(&home(), 2),
            PageClaim::Taken(PageState::Done(1))
        );
    }

    #[test]
    fn the_ledger_refuses_pages_past_its_cap() {
        let mut ledger = ExploreLedger::new();
        for page in 0..PAGE_CAP + 100 {
            ledger.add_page(&format!("http://h:80/p{page}"));
        }
        assert_eq!(
            (ledger.pages(), ledger.claim_page("http://h:80/late", 1)),
            (PAGE_CAP, PageClaim::Full)
        );
    }

    #[test]
    fn adding_a_known_page_changes_nothing() {
        let mut ledger = ExploreLedger::new();
        ledger.claim_page(&home(), 1);
        assert_eq!(
            (ledger.add_page(&home()), ledger.page(&home())),
            (false, Some(PageState::Exploring(1)))
        );
    }

    #[test]
    fn a_second_claim_of_an_action_names_the_worker_pressing_it() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        let first = ledger.claim_action(&home(), "button \"Archive\"", 1, now);
        let second = ledger.claim_action(&home(), "button \"Archive\"", 2, now);
        assert_eq!(
            (first, second),
            (ActionClaim::Won, ActionClaim::Pressing { by: 1 })
        );
    }

    #[test]
    fn a_finished_action_hands_its_endpoints_to_the_next_worker() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        ledger.claim_action(&home(), "button \"Lookup\"", 1, now);
        ledger.record_action(
            &home(),
            "button \"Lookup\"",
            1,
            Outcome::Pressed,
            &endpoints(1),
        );
        assert_eq!(
            ledger.claim_action(&home(), "button \"Lookup\"", 2, now),
            ActionClaim::Done {
                by: 1,
                outcome: Outcome::Pressed,
                endpoints: endpoints(1),
            }
        );
    }

    #[test]
    fn a_page_another_worker_pressed_on_is_done_when_its_holder_ends() {
        let mut ledger = ExploreLedger::new();
        let page = "http://h:80/a";
        ledger.claim_page(page, 1);
        ledger.claim_action(page, "button \"Go\"", 2, Instant::now());
        ledger.record_action(page, "button \"Go\"", 2, Outcome::Pressed, &[]);
        assert_eq!(
            (ledger.release_pages(1), ledger.page(page)),
            (Vec::<String>::new(), Some(PageState::Done(1)))
        );
    }

    #[test]
    fn an_ended_worker_gives_back_pages_it_only_passed_through() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        let (passed, worked) = ("http://h:80/a".to_owned(), "http://h:80/b".to_owned());
        for page in [&home(), &passed, &worked] {
            ledger.claim_page(page, 1);
        }
        ledger.finish_page(&home(), 1);
        ledger.claim_page("http://h:80/c", 2);
        ledger.claim_action(&worked, "button \"Go\"", 1, now);
        ledger.record_action(&worked, "button \"Go\"", 1, Outcome::Pressed, &[]);
        let waiting = ledger.release_pages(1);
        assert_eq!(
            (
                waiting,
                [home().as_str(), &passed, &worked, "http://h:80/c"].map(|page| ledger.page(page))
            ),
            (
                vec![passed.clone()],
                [
                    Some(PageState::Done(1)),
                    Some(PageState::Waiting),
                    Some(PageState::Done(1)),
                    Some(PageState::Exploring(2)),
                ]
            )
        );
    }

    #[test]
    fn the_same_label_on_another_page_is_another_action() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        ledger.claim_action(&home(), "link \"Orders\"", 1, now);
        assert_eq!(
            ledger.claim_action("http://127.0.0.1:8120/cart", "link \"Orders\"", 2, now),
            ActionClaim::Won
        );
    }

    #[test]
    fn a_claim_without_a_result_goes_to_the_next_worker_after_the_timeout() {
        let mut ledger = ExploreLedger::new();
        let then = Instant::now();
        ledger.claim_action(&home(), "button \"Archive\"", 1, then);
        let later = then + CLAIM_TIMEOUT;
        assert_eq!(
            (
                ledger.claim_action(&home(), "button \"Archive\"", 2, later),
                ledger.claim_action(&home(), "button \"Archive\"", 1, later),
            ),
            (ActionClaim::Won, ActionClaim::Pressing { by: 2 })
        );
    }

    #[test]
    fn a_released_action_can_be_claimed_by_another_worker() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        ledger.claim_action(&home(), "button \"Archive\"", 1, now);
        ledger.release_action(&home(), "button \"Archive\"", 1);
        assert_eq!(
            ledger.claim_action(&home(), "button \"Archive\"", 2, now),
            ActionClaim::Won
        );
    }

    #[test]
    fn only_the_claiming_worker_can_release_or_record() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        ledger.claim_action(&home(), "button \"Archive\"", 1, now);
        ledger.release_action(&home(), "button \"Archive\"", 2);
        ledger.record_action(&home(), "button \"Archive\"", 2, Outcome::Failed, &[]);
        assert_eq!(
            ledger.claim_action(&home(), "button \"Archive\"", 3, now),
            ActionClaim::Pressing { by: 1 }
        );
    }

    #[test]
    fn actions_past_the_page_cap_are_untracked() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        for n in 0..ACTIONS_PER_PAGE {
            ledger.claim_action(&home(), &format!("button \"b{n}\""), 1, now);
        }
        assert_eq!(
            ledger.claim_action(&home(), "button \"one more\"", 1, now),
            ActionClaim::Untracked
        );
    }

    #[test]
    fn mark_names_the_worker_still_pressing() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        ledger.claim_action(&home(), "button \"Lookup\"", 1, now);
        assert_eq!(
            ledger.mark(&home(), "button \"Lookup\"", 2, now),
            Some("(worker 1 pressing)".to_owned())
        );
    }

    #[test]
    fn mark_lists_what_a_press_called_without_the_origin() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        let called = [
            "GET http://127.0.0.1:8120/api/lookup".to_owned(),
            "POST http://127.0.0.1:8120/api/basket/lines".to_owned(),
        ];
        ledger.claim_action(&home(), "button \"Lookup\"", 1, now);
        ledger.record_action(&home(), "button \"Lookup\"", 1, Outcome::Pressed, &called);
        assert_eq!(
            ledger.mark(&home(), "button \"Lookup\"", 2, now),
            Some("(worker 1 pressed: GET /api/lookup; POST /api/basket/lines)".to_owned())
        );
    }

    #[test]
    fn mark_says_when_a_press_called_nothing_or_was_held() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        for (label, outcome) in [
            ("button \"A\"", Outcome::Pressed),
            ("button \"B\"", Outcome::Held),
        ] {
            ledger.claim_action(&home(), label, 1, now);
            ledger.record_action(&home(), label, 1, outcome, &[]);
        }
        assert_eq!(
            [
                ledger.mark(&home(), "button \"A\"", 2, now),
                ledger.mark(&home(), "button \"B\"", 2, now),
            ],
            [
                Some("(worker 1 pressed: no API call)".to_owned()),
                Some("(worker 1 pressed: held by the fence)".to_owned()),
            ]
        );
    }

    #[test]
    fn mark_is_none_for_the_worker_own_press_and_an_unknown_label() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        ledger.claim_action(&home(), "button \"Lookup\"", 1, now);
        assert_eq!(
            [
                ledger.mark(&home(), "button \"Lookup\"", 1, now),
                ledger.mark(&home(), "button \"Other\"", 2, now),
            ],
            [None, None]
        );
    }

    #[test]
    fn mark_tells_of_the_same_label_pressed_on_another_page() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        ledger.claim_action(&home(), "link \"Orders\"", 1, now);
        ledger.record_action(
            &home(),
            "link \"Orders\"",
            1,
            Outcome::Pressed,
            &endpoints(1),
        );
        assert_eq!(
            ledger.mark("http://127.0.0.1:8120/cart", "link \"Orders\"", 2, now),
            Some("(pressed on /: GET /api/0)".to_owned())
        );
    }

    #[test]
    fn refusal_tells_the_worker_who_pressed_and_what_it_called() {
        let done = ActionClaim::Done {
            by: 1,
            outcome: Outcome::Pressed,
            endpoints: endpoints(1),
        };
        assert_eq!(
            [
                refusal(&done, "button \"Lookup\""),
                refusal(&ActionClaim::Pressing { by: 3 }, "button \"Lookup\""),
                refusal(&ActionClaim::Won, "button \"Lookup\""),
                refusal(&ActionClaim::Untracked, "button \"Lookup\""),
            ],
            [
                Some("Skipped: worker 1 already pressed button \"Lookup\" on this page (GET /api/0). Pick another element.".to_owned()),
                Some("Skipped: worker 3 is pressing button \"Lookup\" on this page. Pick another element.".to_owned()),
                None,
                None,
            ]
        );
    }

    #[test]
    fn actions_on_pages_past_the_page_cap_are_untracked() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        for n in 0..PAGE_CAP {
            ledger.claim_action(&format!("http://h:80/p{n}"), "button \"Go\"", 1, now);
        }
        assert_eq!(
            ledger.claim_action("http://h:80/one-more", "button \"Go\"", 1, now),
            ActionClaim::Untracked
        );
    }

    #[test]
    fn recorded_endpoints_are_kept_once_and_capped() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        let mut seen = endpoints(ENDPOINTS_PER_ACTION + 4);
        seen.insert(1, seen[0].clone());
        ledger.claim_action(&home(), "button \"All\"", 1, now);
        ledger.record_action(&home(), "button \"All\"", 1, Outcome::Pressed, &seen);
        let ActionClaim::Done {
            endpoints: kept, ..
        } = ledger.claim_action(&home(), "button \"All\"", 2, now)
        else {
            panic!("the action has a result");
        };
        assert_eq!(kept, endpoints(ENDPOINTS_PER_ACTION));
    }
}
