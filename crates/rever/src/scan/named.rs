//! The calls a site has besides those its pages made: a form nobody sent and a call that
//! only a script names. And the pages the server wrote itself, which answer with the data
//! of a user as a call does. No model reads for this.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, LazyLock};

use regex::Regex;
use rever_analysis::endpoint_template::{fold_items, is_file_address};
use rever_analysis::operation::Operations;
use rever_analysis::source_scan::{Templates, UNKNOWN_METHOD, inline_scripts, scan_sources};
use rever_core::secret_scan::mask_body_secrets;
use rever_core::traffic::{StoredRequest, site_call};
use rever_scope::scope::port_key;
use rever_tools_redteam::weakness::{is_screen, takes_many};
use serde_json::Value;

/// One of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Named {
    /// [`UNKNOWN_METHOD`] when the script does not say it.
    pub(crate) method: String,
    /// The whole address. A part that a script computes reads `:id`.
    pub(crate) url: String,
    pub(crate) by: NamedBy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NamedBy {
    /// A form with these fields, each with the limits the page sets on it, and what is odd
    /// about one of many.
    Form {
        fields: Vec<String>,
        odd: String,
    },
    Script,
    /// A page the server wrote, which came with this request.
    Page(String),
    /// What a call does at an address that takes many: the operation of GraphQL, the method of
    /// an RPC, the word in `action=`. With its best request and the status of that, or `None`
    /// when only a script names it.
    Operation {
        name: String,
        request: Option<(String, u16)>,
    },
}

/// What the captured answers of a site say about its calls.
#[derive(Clone, Debug, Default)]
pub(crate) struct Site {
    /// The calls no page made.
    pub(crate) named: Vec<Named>,
    /// The addresses with the name of an item in them ([`crate::scan_items`]).
    pub(crate) items: Templates,
    /// The paths that have another screen for each word in a parameter: `/index.php` and `page`
    /// for `/index.php?page=profile`. Each of these is a call of its own.
    pub(crate) screens: BTreeSet<(String, String)>,
    /// The method and the address of each form with the page that has it.
    pub(crate) forms: BTreeSet<(String, String, String)>,
    /// What a captured request sent and got, by its id, cut and without its secrets: a session
    /// that has it in front of it does not read each request first.
    pub(crate) samples: HashMap<String, String>,
    /// By the address of a list the parameters that the server listens to and no page sends
    /// ([`super::fields`]).
    pub(crate) fields: Vec<(String, Vec<String>)>,
    /// By the method and the address of a write the fields that its thing has in the answers
    /// and that it does not send ([`super::fields::unsent`]).
    pub(crate) unsent: Vec<(String, String, Vec<String>)>,
    /// A pause of the site began before all its lists were asked.
    pub(crate) lists_wait: bool,
}

/// Requests that have a sample, and the letters of what is sent and of what comes back.
const SAMPLES: usize = 800;
const SENT: usize = 400;
const GOT: usize = 800;

/// What `row` sent and got, in two lines at most. Empty when it has neither.
pub(super) fn sample(row: &StoredRequest) -> String {
    let cut = |text: &str, most: usize| {
        // No more than this is masked and written in one line.
        let end = text
            .char_indices()
            .nth(8 * most)
            .map_or(text.len(), |(at, _)| at);
        let text = mask_body_secrets(&text[..end]);
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        match text.char_indices().nth(most) {
            Some((at, _)) => format!("{}…", &text[..at]),
            None => text,
        }
    };
    let mut lines = Vec::new();
    if let Some(sent) = row
        .request_post_data
        .as_deref()
        .filter(|sent| !sent.is_empty())
    {
        let what = match row.resource_type.as_str() {
            "WebSocket" => "보낸 메시지",
            _ => "보낸 본문",
        };
        lines.push(format!("{what}: {}", cut(sent, SENT)));
    }
    let got = row.response_body.as_deref().filter(|got| !got.is_empty());
    let text = row.response_body_base64 != Some(true);
    if let Some(got) = got.filter(|_| text) {
        let html = row
            .mime_type
            .as_deref()
            .is_some_and(|mime| mime.contains("html"));
        let got = if html {
            cut(&shown(got), GOT)
        } else {
            cut(got, GOT)
        };
        let what = match row.resource_type.as_str() {
            "WebSocket" => "받은 메시지",
            _ if html => "화면의 글",
            _ => "받은 답",
        };
        lines.push(format!("{what}: {got}"));
    }
    lines.join("\n")
}

/// Reads the captured `rows` of the site of `target`.
pub(crate) fn read_site(rows: &[Arc<StoredRequest>], target: &str) -> Site {
    let site = port_key(target);
    let here = rows.iter().filter(|row| port_key(&row.url) == site);
    let mut items = Templates::default();
    crate::scan_items::learn(&here.map(Arc::as_ref).collect::<Vec<_>>(), &mut items);
    let (named, screens, forms) = named_calls(rows, target, &mut items);
    let here = rows.iter().filter(|row| port_key(&row.url) == site);
    let read = here.filter(|row| site_call(row).is_some() || row.resource_type == "Document");
    let samples = read.take(SAMPLES);
    let samples = samples.map(|row| (row.request_id.clone(), sample(row)));
    Site {
        named,
        items,
        screens,
        forms,
        samples: samples.filter(|(_, sample)| !sample.is_empty()).collect(),
        fields: Vec::new(),
        unsent: Vec::new(),
        lists_wait: false,
    }
}

/// How much of one script is read, and of all of them.
const SCRIPT_BYTES: usize = 2 * 1024 * 1024;
const SCRIPTS_BYTES: usize = 16 * 1024 * 1024;
/// Letters a page shows at least when the server wrote it. The frame that a script fills in
/// shows next to nothing.
const WRITTEN: usize = 200;

fn built_in(pattern: &str) -> Regex {
    Regex::new(pattern).expect("built-in pattern compiles")
}

/// The value of an attribute in the text of a tag.
fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    static ATTRIBUTES: LazyLock<Regex> =
        LazyLock::new(|| built_in(r#"(?s)([A-Za-z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#));
    ATTRIBUTES
        .captures_iter(tag)
        .find(|found| found[1].eq_ignore_ascii_case(name))
        .and_then(|found| found.get(2).or(found.get(3)).or(found.get(4)))
        .map(|value| value.as_str())
}

/// A form as a page has it.
struct Form {
    method: String,
    url: url::Url,
    fields: Vec<String>,
    /// What the page allows in a field: `("amount", "max")` is `24`.
    limits: BTreeMap<(String, &'static str), String>,
    /// What the page says in front of it: `Only 2 left in stock` of WooCommerce.
    beside: String,
}

/// Attributes that limit a field.
const LIMITS: [&str; 5] = ["max", "maxlength", "min", "pattern", "step"];
/// Letters of the text in front of a form that are read.
const BESIDE: usize = 600;

/// The forms of a page at `url`.
fn forms(url: &url::Url, html: &str) -> Vec<Form> {
    static FORM: LazyLock<Regex> =
        LazyLock::new(|| built_in(r"(?is)<form\b([^>]*)>(.*?)(?:</form>|$)"));
    static FIELD: LazyLock<Regex> =
        LazyLock::new(|| built_in(r"(?is)<(input|select|textarea|button)\b([^>]*)>"));
    static OPTION: LazyLock<Regex> = LazyLock::new(|| built_in(r"(?is)<option\b([^>]*)>([^<]*)"));
    let mut end = 0;
    let form = |found: regex::Captures| {
        let whole = found.get(0)?;
        let mut from = whole.start().saturating_sub(BESIDE).max(end);
        while !html.is_char_boundary(from) {
            from += 1;
        }
        let beside = shown(&html[from..whole.start()]);
        end = whole.end();
        let tag = found.get(1).map_or("", |tag| tag.as_str());
        let action = attribute(tag, "action")
            .unwrap_or_default()
            .replace("&amp;", "&");
        let method = attribute(tag, "method")
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let inside = found.get(2).map_or("", |inside| inside.as_str());
        let mut fields: Vec<String> = Vec::new();
        let mut limits = BTreeMap::new();
        for field in FIELD.captures_iter(inside) {
            let tag = field.get(2)?.as_str();
            let name = attribute(tag, "name").unwrap_or_default();
            if name.is_empty() || fields.iter().any(|known| known == name) {
                continue;
            }
            fields.push(name.to_owned());
            let mut limit = |what: &'static str, value: String| {
                limits.insert((name.to_owned(), what), value);
            };
            for what in LIMITS {
                if let Some(value) = attribute(tag, what) {
                    limit(what, value.to_owned());
                }
            }
            let bare = tag.to_ascii_lowercase();
            for what in ["disabled", "readonly"] {
                if bare.split_whitespace().any(|word| word == what) {
                    limit(what, String::new());
                }
            }
            if attribute(tag, "type").is_some_and(|kind| kind.eq_ignore_ascii_case("hidden")) {
                limit("hidden", String::new());
            }
            if field[1].eq_ignore_ascii_case("select") {
                let list = &inside[field.get(0)?.end()..];
                let end = list
                    .to_ascii_lowercase()
                    .find("</select")
                    .unwrap_or(list.len());
                let options = OPTION.captures_iter(&list[..end]).map(|option| {
                    let value = attribute(&option[1], "value").map(str::to_owned);
                    value.unwrap_or_else(|| option[2].trim().to_owned())
                });
                let options: Vec<String> = options.take(12).collect();
                // A script fills in a list that is empty in the page.
                if !options.is_empty() {
                    limit("options", options.join("|"));
                }
            }
        }
        Some(Form {
            method,
            url: url.join(&action).ok()?,
            fields,
            limits,
            beside,
        })
    };
    FORM.captures_iter(html).filter_map(form).collect()
}

/// How many addresses that differ in one part make that part the name of an item.
const SIBLINGS: usize = 3;

/// Adds to `items` the addresses of `calls` (a method, a path and what else tells a call from
/// another) that differ in one part only.
fn learn_siblings<T: Ord + Clone>(
    calls: impl Iterator<Item = (String, String, T)>,
    items: &mut Templates,
) {
    let mut seen: BTreeMap<(String, String, T), BTreeSet<String>> = BTreeMap::new();
    for (method, path, kind) in calls {
        for open in open_paths(&path, false) {
            let same = seen
                .entry((method.clone(), open.path, kind.clone()))
                .or_default();
            same.insert(open.word);
        }
    }
    for ((method, path, _), words) in seen {
        if words.len() >= SIBLINGS {
            items.add(&method, &path);
        }
    }
}

/// Whether `name` is written like the name of what a call does: `rooms.list`.
fn is_call_name(name: &str) -> bool {
    let word = |part: &str| {
        part.starts_with(|c: char| c.is_ascii_alphabetic())
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    name.contains('.')
        && name.split('.').all(word)
        && !is_file_address(name)
        && !rever_cli_spec::cli_spec::static_asset(name)
}

/// Keeps the names of what `calls` (a method and an address) do as they are: a site with
/// `/do/rooms.list` and `/do/rooms.book` has as many calls as it has names, and may list them
/// like items. Several of them begin with the same word, which the names of people and files
/// do not.
fn keep_names<'a>(
    calls: impl Iterator<Item = (&'a str, String)>,
    target: &url::Url,
    items: &mut Templates,
) {
    let mut folders: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    for (method, url) in calls {
        let path = target.join(&url).map(|url| url.path().to_owned());
        if let Some((folder, name)) = path.as_deref().ok().and_then(|path| path.rsplit_once('/')) {
            let names = folders.entry(folder.to_owned()).or_default();
            names.insert((name.to_owned(), method.to_owned()));
        }
    }
    for (folder, calls) in folders {
        let all: BTreeSet<&str> = calls.iter().map(|(name, _)| name.as_str()).collect();
        let named: Vec<&str> = all.iter().copied().filter(|it| is_call_name(it)).collect();
        let first = named.iter().filter_map(|name| name.split('.').next());
        let first: BTreeSet<&str> = first.collect();
        if named.len() < 2 || 3 * named.len() < 2 * all.len() || 3 * first.len() > 2 * named.len() {
            continue;
        }
        for (name, method) in calls.iter().filter(|(name, _)| is_call_name(name)) {
            let path = format!("{folder}/{name}");
            let methods = match method.as_str() {
                UNKNOWN_METHOD => vec!["GET", "POST"],
                method => vec![method],
            };
            for method in methods {
                items.add(method, &path);
            }
        }
    }
}

/// Whether a part of an address is the root of an API: what stands behind it is a call.
pub(super) fn is_root(part: &str) -> bool {
    let version = part.strip_prefix('v');
    ["ajax", "api", "rest", "rpc"].contains(&part)
        || version.is_some_and(|rest| rest.parse::<u32>().is_ok())
}

/// The parts of `path`, with `:id` for each code and number.
fn open_codes(path: &str) -> Vec<String> {
    fold_items(path).split('/').map(str::to_owned).collect()
}

/// An address with one word left open.
struct Open {
    path: String,
    /// The part that the word stood in, and the word.
    at: usize,
    word: String,
}

/// `path` with each word left open in turn, but the first and one behind the root of an API:
/// those are places of the site and no items. For pages its `codes` are open too: `/c/support/9`
/// and `/c/ideas/4`, two categories of Discourse, are both `/c/{id}/:id`. A word behind a code
/// is what is done with an item, so there only the words of one item are held together.
fn open_paths(path: &str, codes: bool) -> Vec<Open> {
    let folded = open_codes(path);
    let parts: Vec<String> = path.split('/').map(str::to_owned).collect();
    let is_code = |at: usize| folded[at].starts_with(":id");
    let open = |at: usize| {
        let whole = !codes || is_code(at - 1);
        let mut open = if whole { parts.clone() } else { folded.clone() };
        open[at] = "{id}".to_owned();
        Open {
            path: open.join("/"),
            at,
            word: parts[at].clone(),
        }
    };
    let named = |at: &usize| !parts[*at].is_empty() && !is_code(*at) && !is_root(&parts[*at - 1]);
    (2..parts.len()).filter(named).map(open).collect()
}

/// The words at one place of the addresses of a site: names of items, and words that lead to a
/// page of their own.
#[derive(Debug, Default)]
struct Words {
    items: BTreeSet<String>,
    own: BTreeSet<String>,
}

/// The words that the pages made sure, by the address up to them.
type Places = BTreeMap<String, Words>;

/// Adds the address of a call (a method and a path) to `items` when the name of an item stands
/// in it: `/r/news/comments/9` and `/r/books/comments/4` of Reddit are one call once the pages
/// say that `news` and `books` are items. A word that has a page of its own stays.
fn learn_behind(method: &str, path: &str, places: &Places, items: &mut Templates) {
    let mut parts = open_codes(path);
    let mut known = false;
    for at in 2..parts.len() {
        let place = format!("{}/{{id}}", parts[..at].join("/"));
        let Some(words) = places.get(&place) else {
            continue;
        };
        if words.items.contains(&parts[at]) {
            parts[at] = "{id}".to_owned();
            known = true;
        } else if words.own.contains(&parts[at]) {
            known = true;
        }
    }
    if known {
        items.add(method, &parts.join("/"));
    }
}

/// The path of `form` with its items as `:id`.
fn folded(form: &Form, items: &Templates) -> String {
    let path = items.fold(&form.method, form.url.path());
    fold_items(&path.unwrap_or_else(|| form.url.path().to_owned()))
}

/// The forms of one endpoint as one call: its fields with the limits that most of them have,
/// and the one that has another limit. That one is where a rule of the site stands.
///
/// A list has a form for each of its items in the shops of Magento (`tocart-form` in the
/// template `product/list.phtml`) and wherever a page of Rails writes a `button_to` in each
/// row. The number field of WooCommerce (`global/quantity-input.php`) gets its `max` from the
/// one product: from its stock, or 1 when it is sold individually. Its words about the stock
/// stand in front of the form ([`Form::beside`]).
fn as_one(forms: &[&Form]) -> Option<Named> {
    let first = forms.first()?;
    // By the value of the limit the forms that have it.
    type Values<'a> = BTreeMap<Option<&'a String>, Vec<&'a Form>>;
    let mut limits: BTreeMap<&(String, &'static str), Values> = BTreeMap::new();
    for form in forms {
        for key in form.limits.keys() {
            limits.entry(key).or_default();
        }
    }
    for (key, values) in &mut limits {
        for form in forms {
            values.entry(form.limits.get(*key)).or_default().push(form);
        }
    }
    let write = |what: &str, value: Option<&String>| match value {
        None => format!("no {what}"),
        Some(value) if value.is_empty() => what.to_owned(),
        Some(value) => format!("{what} {}", value.chars().take(60).collect::<String>()),
    };
    let mut fields: Vec<String> = Vec::new();
    for form in forms {
        for field in &form.fields {
            if fields.contains(field) {
                continue;
            }
            fields.push(field.clone());
        }
    }
    let (mut said, mut odd) = (BTreeMap::<&String, Vec<String>>::new(), Vec::new());
    for ((field, what), values) in &limits {
        let Some((usual, of)) = values.iter().max_by_key(|(_, forms)| forms.len()) else {
            continue;
        };
        if usual.is_some() {
            said.entry(field).or_default().push(write(what, *usual));
        }
        for (value, forms) in values.iter().filter(|(value, _)| value != &usual) {
            // Of forty items a few have another limit. When each has its own, none is odd.
            if 5 * forms.len() <= of.len() + forms.len()
                && let Some(form) = forms.first()
            {
                let beside: String = form.beside.chars().take(120).collect();
                odd.push(format!(
                    "{} 에서는 {field} 이 {}{}",
                    form.url.path(),
                    write(what, *value),
                    if beside.is_empty() {
                        String::new()
                    } else {
                        format!(" (화면: {beside})")
                    }
                ));
            }
        }
    }
    let fields = fields.into_iter().map(|field| match said.get(&&field) {
        Some(limits) => format!("{field} ({})", limits.join(", ")),
        None => field,
    });
    odd.truncate(4);
    if forms.len() > 1 {
        odd.insert(0, format!("이런 폼이 {}개 있다", forms.len()));
    }
    Some(Named {
        method: first.method.clone(),
        url: first.url.clone().into(),
        by: NamedBy::Form {
            fields: fields.collect(),
            odd: odd.join(". "),
        },
    })
}

/// What tells one kind of page from another.
#[derive(Clone, Debug, Default)]
struct Kind {
    /// What two of a kind have to the letter: the forms, the scripts, the columns of the
    /// tables and the names of the parameters. Of an answer that is no page, its fields.
    signs: BTreeSet<String>,
    /// The names of the parts. One text has a note or a list that the next one has not.
    parts: BTreeSet<String>,
    /// What the values of a thing are called on its page, when its address has a code: the page
    /// of an order and that of a message can be built of the same parts.
    labels: BTreeSet<String>,
    /// The site did not give it, so nothing says what it is.
    refused: bool,
    /// How many there are at least of a kind.
    siblings: usize,
}

/// Tags that a text has in it, and those that every page has.
const TEXT_TAGS: [&str; 46] = [
    "a",
    "abbr",
    "b",
    "blockquote",
    "body",
    "br",
    "cite",
    "code",
    "dd",
    "dl",
    "dt",
    "em",
    "figcaption",
    "figure",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "hr",
    "html",
    "i",
    "img",
    "kbd",
    "li",
    "link",
    "mark",
    "meta",
    "ol",
    "p",
    "pre",
    "q",
    "s",
    "script",
    "small",
    "span",
    "strong",
    "style",
    "sub",
    "sup",
    "time",
    "title",
    "u",
    "ul",
];
/// How many answers that are no page make a kind. Three lists of one thing (`mine`, `open`,
/// `all`) are three calls, and the texts of an area are many.
const ANSWERS: usize = 5;
/// The largest answer that is read for its fields, and the fewest fields that say something.
const ANSWER_BYTES: usize = 256 * 1024;
const ANSWER_FIELDS: usize = 3;

/// The kind of the page at `url`, which has these `forms`.
fn kind_of_page(url: &url::Url, html: &str, forms: &[Form]) -> Kind {
    static TAG: LazyLock<Regex> = LazyLock::new(|| built_in(r#"(?i)<([a-z][a-z0-9-]*)\b([^>]*)>"#));
    static COLUMN: LazyLock<Regex> = LazyLock::new(|| built_in(r"(?is)<th\b[^>]*>(.*?)</th>"));
    static VALUES: LazyLock<Regex> =
        LazyLock::new(|| built_in(r#""[^"\n]*"|'[^'\n]*'|`[^`]*`|\d+"#));
    static LABEL: LazyLock<Regex> =
        LazyLock::new(|| built_in(r"(?is)<(?:dt|label)\b[^>]*>(.*?)</(?:dt|label)>"));
    let mut kind = Kind {
        siblings: SIBLINGS,
        ..Kind::default()
    };
    if open_codes(url.path()).contains(&":id".to_owned()) {
        let labels = LABEL.captures_iter(html).take(200);
        let labels = labels.map(|label| shown(&label[1]).to_lowercase());
        kind.labels = labels.filter(|label| !label.is_empty()).collect();
    }
    let signs = &mut kind.signs;
    signs.extend(
        forms
            .iter()
            .map(|form| format!("form {} {}", form.method, form.fields.join(","))),
    );
    signs.extend(url.query_pairs().map(|(name, _)| format!("?{name}")));
    signs.extend(
        COLUMN
            .captures_iter(html)
            .map(|column| format!("column {}", shown(&column[1]))),
    );
    signs.extend(inline_scripts(html).into_iter().map(|(_, script)| {
        let mut hasher = DefaultHasher::new();
        VALUES.replace_all(script, "").hash(&mut hasher);
        format!("script {}", hasher.finish())
    }));
    for tag in TAG.captures_iter(html).take(4_000) {
        let name = tag[1].to_ascii_lowercase();
        if name == "script" {
            let source = attribute(&tag[2], "src").and_then(|source| source.split('?').next());
            signs.extend(source.map(|source| format!("script {source}")));
        }
        let classes = attribute(&tag[2], "class").unwrap_or_default();
        kind.parts
            .extend(classes.split_whitespace().map(str::to_owned));
        if !TEXT_TAGS.contains(&name.as_str()) {
            kind.parts.insert(name);
        }
    }
    kind
}

/// The kind of an answer that is no page. `None` for one that says too little.
fn kind_of_answer(url: &url::Url, text: &str) -> Option<Kind> {
    fn fields(value: &Value, depth: usize, at: &str, out: &mut BTreeSet<String>) {
        match value {
            Value::Object(object) if depth > 0 => {
                for (name, value) in object {
                    let at = format!("{at}.{name}");
                    fields(value, depth - 1, &at, out);
                    out.insert(at);
                }
            }
            Value::Array(items) => {
                for item in items.iter().take(5) {
                    fields(item, depth, at, out);
                }
            }
            _ => {}
        }
    }
    if text.len() > ANSWER_BYTES || !text.trim_start().starts_with(['{', '[']) {
        return None;
    }
    let mut signs = BTreeSet::new();
    fields(&serde_json::from_str(text).ok()?, 4, "", &mut signs);
    if signs.len() < ANSWER_FIELDS {
        return None;
    }
    signs.extend(url.query_pairs().map(|(name, _)| format!("?{name}")));
    Some(Kind {
        signs,
        siblings: ANSWERS,
        ..Kind::default()
    })
}

/// Whether the pages of one path, which differ in the word of a parameter, are other screens.
/// The items of one list look alike whatever its filter is.
fn are_screens(pages: &[Kind]) -> bool {
    let of_all = |part: &&String| pages.iter().all(|page| page.parts.contains(*part));
    let own = |page: &Kind| -> BTreeSet<String> {
        let parts = page.parts.iter();
        parts.filter(|part| !of_all(part)).cloned().collect()
    };
    let Some((first, others)) = pages.split_first() else {
        return false;
    };
    let of_first = own(first);
    others.iter().any(|page| {
        let own = own(page);
        let all = own.union(&of_first).count();
        page.signs != first.signs || all >= 4 && 4 * own.intersection(&of_first).count() < all
    })
}

/// The parts that most areas of the site have in their pages: its frame, which tells no page
/// from another.
fn frame(pages: &BTreeMap<String, Kind>) -> BTreeSet<&str> {
    let mut areas = BTreeSet::new();
    let mut found: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for (path, kind) in pages.iter().filter(|(_, kind)| !kind.parts.is_empty()) {
        let area = fold_items(path.rsplit_once('/').map_or("", |(area, _)| area));
        for part in &kind.parts {
            found.entry(part).or_default().insert(area.clone());
        }
        areas.insert(area);
    }
    found
        .into_iter()
        .filter(|(_, here)| here.len() >= 2 && 5 * here.len() >= 3 * areas.len())
        .map(|(part, _)| part)
        .collect()
}

/// Adds the pages of one kind whose addresses differ in one part to `items`, by their path.
/// Of the pages at one place the kind with the most is one call. Each of the others keeps its
/// own address: what is built otherwise, or refused, is not the same call. Gives the words that
/// stand at the places it found.
fn learn_pages(pages: &BTreeMap<String, Kind>, items: &mut Templates) -> Places {
    let frame = frame(pages);
    let own = |kind: &Kind| -> BTreeSet<String> {
        let own = kind.parts.iter();
        own.filter(|part| !frame.contains(part.as_str()))
            .cloned()
            .collect()
    };
    let alike = |a: &(&Kind, BTreeSet<String>), b: &(&Kind, BTreeSet<String>)| {
        let half = |a: &BTreeSet<String>, b: &BTreeSet<String>| {
            2 * a.intersection(b).count() >= a.union(b).count()
        };
        a.0.signs == b.0.signs && half(&a.1, &b.1) && half(&a.0.labels, &b.0.labels)
    };
    // Each page goes with the first one that is built like it.
    let mut kinds: Vec<(&Kind, BTreeSet<String>)> = Vec::new();
    // By the address with one part left open: what stands there in the pages of each kind.
    let mut places: BTreeMap<(String, usize), BTreeMap<usize, BTreeSet<String>>> = BTreeMap::new();
    for (path, kind) in pages {
        let this = (kind, own(kind));
        let known = kinds.iter().position(|kind| alike(kind, &this));
        let kind = known.unwrap_or_else(|| {
            kinds.push(this);
            kinds.len() - 1
        });
        for open in open_paths(path, true) {
            let place = places.entry((open.path, open.at)).or_default();
            place.entry(kind).or_default().insert(open.word);
        }
    }
    let mut known = Places::new();
    for ((path, at), of_place) in places {
        // What is refused can be anything: `/admin/users/7` and `/admin/orders/9` are two.
        let behind = path
            .split('/')
            .skip(at + 1)
            .any(|part| part.starts_with(":id"));
        let says = |kind: &usize| !behind || !kinds[*kind].0.refused;
        let known_kinds = of_place.iter().filter(|(kind, _)| says(kind));
        let most = known_kinds.max_by_key(|(_, words)| words.len());
        let Some((_, most)) = most.filter(|(kind, words)| words.len() >= kinds[**kind].0.siblings)
        else {
            continue;
        };
        items.add("GET", &path);
        // An item that is closed or of somebody else has a page of another kind. A name that
        // has both says that the names there are items, too.
        let of_items =
            |(kind, words): &(&usize, &BTreeSet<String>)| says(kind) && !words.is_disjoint(most);
        let of_items = of_place.iter().filter(of_items);
        let of_items: BTreeSet<&String> = of_items.flat_map(|(_, words)| words).collect();
        let mut parts: Vec<&str> = path.split('/').collect();
        let place = known.entry(parts[..=at].join("/")).or_default();
        for word in of_place.values().flatten() {
            if of_items.contains(word) {
                place.items.insert(word.clone());
                continue;
            }
            place.own.insert(word.clone());
            parts[at] = word;
            items.add("GET", &parts.join("/"));
        }
    }
    // What is an item on one page is one on the others.
    for words in known.values_mut() {
        words.own.retain(|word| !words.items.contains(word));
    }
    known
}

/// The text a page shows, without its scripts and tags.
fn shown(html: &str) -> String {
    static HIDDEN: LazyLock<Regex> = LazyLock::new(|| {
        built_in(
            r"(?is)<(?:script|style|template|noscript|svg)\b.*?</(?:script|style|template|noscript|svg)>|<!--.*?-->|<[^>]*>",
        )
    });
    let text = HIDDEN.replace_all(html, " ");
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The operations of the addresses that take many: what the pages called, and for GraphQL
/// what the `scripts` name besides.
fn operations(rows: &[&StoredRequest], scripts: &[(&str, &str)]) -> Vec<Named> {
    static DOCUMENT: LazyLock<Regex> = LazyLock::new(|| {
        built_in(r"\b(?:query|mutation)\s+([A-Za-z_]\w*)\s*(?:@\w|\{\s*[A-Za-z_.]|\(\s*\$)")
    });
    let all = Operations::read(rows.iter().copied());
    // By the address and the operation. The first good answer is the one of a page.
    let mut found: BTreeMap<(String, String), BTreeMap<String, &StoredRequest>> = BTreeMap::new();
    let calls = rows.iter().copied();
    for row in calls.filter(|row| site_call(row).is_some()) {
        let Ok(url) = url::Url::parse(&row.url) else {
            continue;
        };
        let address = found.entry((row.method.clone(), fold_items(url.path())));
        let address = address.or_default();
        let names = all.of(row);
        for name in names.split('+').filter(|name| !name.is_empty()) {
            let failed = |row: &StoredRequest| !matches!(row.status, Some(200..300));
            let rank = |row: &StoredRequest| (failed(row), row.started_at);
            let held = address.entry(name.to_owned()).or_insert(row);
            if rank(row) < rank(held) {
                *held = row;
            }
        }
    }
    let mut named = Vec::new();
    for ((method, path), names) in found {
        let Some(first) = names.values().next() else {
            continue;
        };
        let graphql = first
            .request_post_data
            .as_deref()
            .and_then(|body| serde_json::from_str::<Value>(body).ok())
            .is_some_and(|body| body.get("query").is_some() || body.get("extensions").is_some());
        // A word like `pause` that every call to an address has names no other one.
        if names.len() < 2 && !graphql && !takes_many(&path) {
            continue;
        }
        let url = first.url.split(['?', '#']).next().unwrap_or(&first.url);
        let mut add = |name: &str, request| {
            named.push(Named {
                method: method.clone(),
                url: url.to_owned(),
                by: NamedBy::Operation {
                    name: name.to_owned(),
                    request,
                },
            });
        };
        for (name, row) in &names {
            add(
                name,
                Some((row.request_id.clone(), row.status.unwrap_or(0))),
            );
        }
        if graphql {
            let documents = scripts.iter().flat_map(|(_, script)| {
                let documents = DOCUMENT.captures_iter(script);
                documents.filter_map(|found| Some(found.get(1)?.as_str()))
            });
            let more: BTreeSet<&str> = documents.collect();
            for name in more.into_iter().filter(|name| !names.contains_key(*name)) {
                add(name, None);
            }
        }
    }
    named
}

/// `/api/users/{id}` and `/api/users/${x}` as `/api/users/:id`.
fn open_values(path: &str) -> String {
    static OPEN: LazyLock<Regex> = LazyLock::new(|| built_in(r"\$?\{[^{}/]*\}"));
    OPEN.replace_all(path, ":id").into_owned()
}

/// [`Site::named`], [`Site::screens`] and [`Site::forms`].
type NamedCalls = (
    Vec<Named>,
    BTreeSet<(String, String)>,
    BTreeSet<(String, String, String)>,
);

/// What the captured `rows` of the site of `target` name, each once. The items it finds in the
/// addresses go to `items`.
fn named_calls(rows: &[Arc<StoredRequest>], target: &str, items: &mut Templates) -> NamedCalls {
    let Ok(target) = url::Url::parse(target) else {
        return Default::default();
    };
    let mut by_screen: BTreeMap<(String, String), Vec<Kind>> = BTreeMap::new();
    let site = port_key(target.as_str());
    let here = |url: &str| port_key(url) == site;
    let body = |row: &'_ StoredRequest| row.response_body_base64 != Some(true);
    let mut found: Vec<Named> = Vec::new();
    let mut add = |named: Named| {
        if here(&named.url) && !found.contains(&named) {
            found.push(named);
        }
    };
    let mut all_forms: Vec<Form> = Vec::new();
    let mut on_pages: BTreeSet<(String, String, String)> = BTreeSet::new();
    // By the path. What a page answers once somebody is signed in counts, and not the refusal
    // before that.
    let mut pages: BTreeMap<String, Kind> = BTreeMap::new();
    let mut scripts: Vec<(&str, &str)> = Vec::new();
    let mut texts: HashSet<String> = HashSet::new();
    let mut budget = SCRIPTS_BYTES;
    let mut fits = |text: &str| {
        let fits = text.len() <= budget.min(SCRIPT_BYTES);
        budget -= if fits { text.len() } else { 0 };
        fits
    };
    for row in rows.iter().filter(|row| here(&row.url) && body(row)) {
        let reads = ["Document", "Fetch", "XHR"].contains(&row.resource_type.as_str())
            && row.method.eq_ignore_ascii_case("GET");
        let place = url::Url::parse(&row.url).ok().filter(|_| reads);
        if let Some(url) = &place
            && let Some(status) = row.status
            && !matches!(status, 200 | 304 | 404 | 410)
        {
            let refused = Kind {
                signs: BTreeSet::from([format!("HTTP {status}")]),
                siblings: SIBLINGS,
                refused: true,
                ..Kind::default()
            };
            pages.entry(url.path().to_owned()).or_insert(refused);
        }
        let Some(text) = row.response_body.as_deref() else {
            continue;
        };
        if let Some(url) = place.filter(|_| row.status == Some(200))
            && row.resource_type != "Document"
            && let Some(kind) = kind_of_answer(&url, text)
        {
            pages.insert(url.path().to_owned(), kind);
        }
        if row.resource_type == "Script" {
            if fits(text) {
                scripts.push((&row.url, text));
            }
            continue;
        }
        let html = row
            .mime_type
            .as_deref()
            .is_some_and(|mime| mime.contains("html"));
        if row.resource_type != "Document" || !html {
            continue;
        }
        let Ok(url) = url::Url::parse(&row.url) else {
            continue;
        };
        let mut of_page = forms(&url, text);
        of_page.retain(|form| here(form.url.as_str()));
        // A list of one page has a form for each of its items.
        let calls = of_page.iter().filter(|form| !form.fields.is_empty());
        let calls = calls.map(|form| {
            let mut fields = form.fields.clone();
            fields.sort();
            (form.method.clone(), form.url.path().to_owned(), fields)
        });
        learn_siblings(calls, items);
        let kind = kind_of_page(&url, text, &of_page);
        let on_page = |form: &Form| (form.method.clone(), form.url.to_string(), row.url.clone());
        on_pages.extend(of_page.iter().map(on_page));
        all_forms.extend(of_page);
        for (_, script) in inline_scripts(text) {
            if fits(script) {
                scripts.push((&row.url, script));
            }
        }
        // Each route of a page that a script fills in gives the same frame.
        let text = shown(text);
        if row.status == Some(200) && text.chars().count() >= WRITTEN && texts.insert(text) {
            for (name, _) in url
                .query_pairs()
                .filter(|(name, value)| is_screen(name, value))
            {
                let place = (url.path().to_owned(), name.into_owned());
                by_screen.entry(place).or_default().push(kind.clone());
            }
            pages.insert(url.path().to_owned(), kind);
            add(Named {
                method: row.method.clone(),
                url: row.url.clone(),
                by: NamedBy::Page(row.request_id.clone()),
            });
        }
    }
    let places = learn_pages(&pages, items);
    by_screen.retain(|_, pages| are_screens(pages));
    let screens: BTreeSet<(String, String)> = by_screen.into_keys().collect();
    let in_scripts = scan_sources(&scripts).endpoints;
    let made = rows.iter().filter(|row| here(&row.url));
    let made = made.map(|row| (row.method.as_str(), row.url.clone()));
    let of_forms = all_forms.iter();
    let of_forms = of_forms.map(|form| (form.method.as_str(), form.url.to_string()));
    let of_scripts = in_scripts.iter();
    let of_scripts = of_scripts.map(|call| (call.method.as_str(), call.url.clone()));
    let calls: Vec<(&str, String)> = made.chain(of_forms).chain(of_scripts).collect();
    for (method, url) in &calls {
        if let Ok(url) = target.join(url) {
            learn_behind(method, url.path(), &places, items);
        }
    }
    keep_names(calls.into_iter(), &target, items);
    // Two forms with other fields are two, wherever they go to.
    let mut endpoints: BTreeMap<(String, String, Vec<&str>), Vec<&Form>> = BTreeMap::new();
    for form in &all_forms {
        let mut path = folded(form, items);
        for (name, value) in form.url.query_pairs() {
            if is_screen(&name, &value) {
                path.push_str(&format!("?{name}={value}"));
            }
        }
        let mut fields: Vec<&str> = form.fields.iter().map(String::as_str).collect();
        fields.sort_unstable();
        let place = (path, form.method.clone(), fields);
        let same = endpoints.entry(place).or_default();
        // The same form on another page.
        let known = |known: &&Form| known.url == form.url && known.limits == form.limits;
        if !same.iter().any(known) {
            same.push(form);
        }
    }
    endpoints
        .values()
        .filter_map(|forms| as_one(forms))
        .for_each(&mut add);
    let calls: Vec<&StoredRequest> = rows
        .iter()
        .map(Arc::as_ref)
        .filter(|row| here(&row.url))
        .collect();
    operations(&calls, &scripts).into_iter().for_each(&mut add);
    for endpoint in in_scripts {
        let path = open_values(&endpoint.url);
        let bare = path.split(['?', '#']).next().unwrap_or(&path);
        if endpoint.commented || rever_cli_spec::cli_spec::static_asset(bare) {
            continue;
        }
        if let Ok(url) = target.join(&path) {
            add(Named {
                method: endpoint.method,
                url: url.into(),
                by: NamedBy::Script,
            });
        }
    }
    (found, screens, on_pages)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = "http://127.0.0.1:8099/";

    fn row(kind: &str, path: &str, mime: &str, body: &str) -> Arc<StoredRequest> {
        Arc::new(StoredRequest {
            request_id: format!("r{path}"),
            method: "GET".to_owned(),
            url: url::Url::parse(SITE).unwrap().join(path).unwrap().into(),
            resource_type: kind.to_owned(),
            mime_type: Some(mime.to_owned()),
            status: Some(200),
            response_body: Some(body.to_owned()),
            ..StoredRequest::default()
        })
    }

    fn lines(rows: &[Arc<StoredRequest>]) -> Vec<String> {
        let line = |named: &Named| {
            let by = match &named.by {
                NamedBy::Form { fields, odd } if odd.is_empty() => {
                    format!("form {}", fields.join(","))
                }
                NamedBy::Form { fields, odd } => format!("form {}; {odd}", fields.join(",")),
                NamedBy::Script => "script".to_owned(),
                NamedBy::Page(id) => format!("page {id}"),
                NamedBy::Operation { name, request } => format!("does {name} {request:?}"),
            };
            let path = named.url.replace(SITE, "/");
            format!("{} {path} {by}", named.method)
        };
        let mut lines: Vec<String> = read_site(rows, SITE).named.iter().map(line).collect();
        lines.sort();
        lines
    }

    #[test]
    fn a_form_and_a_script_name_calls_that_no_page_made() {
        let page = r#"<html><script>fetch('/api/beds')</script>
            <form action="/visit?x=1&amp;y=2" method='post'><input name=day><select name="bed"></select>
            <button name="go" value="1">Go</button><input type="radio" name="bed"></form>
            <form><input type=search name="q"></form></html>"#;
        let script = "async function a(id){return fetch(`/api/beds/${id}/water`,{method:'POST'})}\nfetch('/logo.svg')";
        let rows = [
            row("Document", "/garden/plan", "text/html; charset=utf-8", page),
            row("Script", "/app.js", "text/javascript", script),
            // A script of another site and an answer that is no script.
            row(
                "Script",
                "http://127.0.0.1:9/x.js",
                "text/javascript",
                "fetch('/api/other')",
            ),
            row("Fetch", "/api/text", "text/plain", "fetch('/api/no')"),
        ];
        let found = lines(&rows);
        for expected in [
            "GET /garden/plan form q",
            "POST /api/beds/:id/water script",
            "POST /visit?x=1&y=2 form day,bed,go",
        ] {
            assert!(
                found.iter().any(|line| line == expected),
                "{expected}: {found:#?}"
            );
        }
        assert!(
            found.iter().any(|line| line.contains(" /api/beds script")),
            "{found:#?}"
        );
        for other in ["logo", "other", "/api/no", "page"] {
            assert!(
                !found.iter().any(|line| line.contains(other)),
                "{other}: {found:#?}"
            );
        }
    }

    /// A list has a form for each of its items. They are one call, and the item with a limit of
    /// its own is named.
    #[test]
    fn the_forms_of_a_list_are_one_call_that_names_the_odd_item() {
        let item = |name: &str, max: u32, more: &str| {
            format!(
                "<li><b>{name}</b> {more}<form method=post action='/bulbs/{name}/plant'>\
                 <input type=hidden name=k value=1><input name=count type=number min=1 max={max}>\
                 <select name=bed><option value=a>A<option value=b>B</select></form></li>"
            )
        };
        let names = [
            "red-tulip",
            "blue-iris",
            "early-crocus",
            "tall-lily",
            "dwarf-narcissus",
            "wild-garlic",
        ];
        let mut list: String = names.iter().map(|name| item(name, 24, "")).collect();
        list += &item("snow-drop", 2, "two for each garden");
        let other = "<form method=post action='/bulbs/basket/clear'></form><form action='/find'><input name=q maxlength=40></form>";
        let rows = [row(
            "Document",
            "/bulbs",
            "text/html",
            &format!("{list}{other}"),
        )];
        let found = lines(&rows);
        assert_eq!(
            found,
            [
                "GET /find form q (maxlength 40)",
                "POST /bulbs/basket/clear form ",
                "POST /bulbs/red-tulip/plant form k (hidden),count (max 24, min 1),bed (options a|b); 이런 폼이 7개 있다. /bulbs/snow-drop/plant 에서는 count 이 max 2 (화면: snow-drop two for each garden)",
            ]
        );
        let site = read_site(&rows, SITE);
        assert_eq!(
            site.items.fold("POST", "/bulbs/any-name/plant").as_deref(),
            Some("/bulbs/:id/plant")
        );
        assert_eq!(site.items.fold("POST", "/bulbs/basket/clear"), None);
    }

    /// One address with many operations is as many calls. A script names those that no page
    /// called.
    #[test]
    fn each_operation_of_an_address_is_a_call() {
        let sent = |id: &str, path: &str, body: &str, status: u16, at: u64| {
            let mut sent = (*row("Fetch", path, "application/json", "{}")).clone();
            sent.request_id = id.to_owned();
            sent.method = "POST".to_owned();
            sent.request_post_data = Some(body.to_owned());
            sent.status = Some(status);
            sent.started_at = at;
            Arc::new(sent)
        };
        let ask = |text: &str| format!(r#"{{"query":"{text}","variables":{{}}}}"#);
        let script = "const a = gql`mutation MoveBed($id: ID!) { moveBed(id: $id) { id } }`;\
                      const b = gql`query Beds { beds { id } }`;";
        let rows = [
            sent(
                "g3",
                "/graphql",
                &ask("query Beds { beds { id } }"),
                200,
                30,
            ),
            sent(
                "g2",
                "/graphql",
                &ask("query Beds { beds { id } }"),
                200,
                20,
            ),
            sent(
                "g1",
                "/graphql",
                &ask("query Beds { beds { id } }"),
                401,
                10,
            ),
            sent(
                "g4",
                "/graphql",
                &ask("mutation AddBed { addBed { id } }"),
                200,
                40,
            ),
            sent("a1", "/office.php", "action=list_keys", 200, 50),
            sent("a2", "/office.php", "action=drop_key&id=4", 200, 60),
            // One word is no choice.
            sent("t", "/api/timers/7", r#"{"action":"pause"}"#, 200, 70),
            row("Script", "/app.js", "text/javascript", script),
        ];
        let mut found = lines(&rows);
        found.retain(|line| line.contains(" does "));
        assert_eq!(
            found,
            [
                "POST /graphql does AddBed Some((\"g4\", 200))",
                "POST /graphql does Beds Some((\"g2\", 200))",
                "POST /graphql does MoveBed None",
                "POST /office.php does drop_key Some((\"a2\", 200))",
                "POST /office.php does list_keys Some((\"a1\", 200))",
            ]
        );
    }

    /// What a session would read first stands beside its call, without a password.
    #[test]
    fn a_call_comes_with_what_it_sent_and_got() {
        let mut login = (*row("Fetch", "/api/enter", "application/json", "")).clone();
        login.method = "POST".to_owned();
        login.request_post_data = Some(r#"{"name":"ann","password":"tulip-9"}"#.to_owned());
        login.response_body = Some(format!("{{\n  \"rooms\": [{}7]}}", "12, ".repeat(400)));
        let page = "<html><script>let a = 1;</script><h1>Rooms</h1> <p>Two are free</p></html>";
        let rows = [
            Arc::new(login),
            row("Document", "/rooms", "text/html", page),
            row("Script", "/app.js", "text/javascript", "let b = 2;"),
            {
                let mut live = (*row("WebSocket", "/live", "", "Ann is here")).clone();
                live.request_post_data = Some("join 7".to_owned());
                Arc::new(live)
            },
        ];
        let samples = read_site(&rows, SITE).samples;
        assert_eq!(samples.len(), 3);
        assert_eq!(
            samples["r/live"],
            "보낸 메시지: join 7\n받은 메시지: Ann is here"
        );
        assert_eq!(samples["r/rooms"], "화면의 글: Rooms Two are free");
        let login = &samples["r/api/enter"];
        assert!(
            login.starts_with("보낸 본문: {\"name\":\"ann\",\"password\":\""),
            "{login}"
        );
        assert!(!login.contains("tulip-9"), "{login}");
        let (_, got) = login.split_once("\n받은 답: ").unwrap();
        assert!(
            got.starts_with("{ \"rooms\": [12, 12,") && got.ends_with('…'),
            "{got}"
        );
        assert_eq!(got.chars().count(), GOT + 1);
    }

    /// A site that lists what it can do lists no items. People and files have a dot, too.
    #[test]
    fn the_name_of_what_a_call_does_is_no_item() {
        let list = |names: &[&str]| {
            let names: Vec<_> = names
                .iter()
                .map(|name| serde_json::json!({"id": name}))
                .collect();
            serde_json::json!({ "list": names }).to_string()
        };
        let one = r#"{"name":"a","floor":2,"since":"May","open":true}"#;
        let calls = ["rooms.list", "rooms.book", "rooms.free", "keys.lend"];
        let people = ["ann.fox", "ben.day", "cleo.ray", "dan.may"];
        let mut rows = vec![
            row("Fetch", "/do/about", "application/json", &list(&calls)),
            row("Fetch", "/staff", "application/json", &list(&people)),
        ];
        for name in calls {
            rows.push(row(
                "Fetch",
                &format!("/do/{name}"),
                "application/json",
                one,
            ));
        }
        for name in people {
            rows.push(row(
                "Fetch",
                &format!("/staff/{name}"),
                "application/json",
                one,
            ));
        }
        let items = read_site(&rows, SITE).items;
        assert_eq!(items.fold("GET", "/do/rooms.book"), None);
        assert_eq!(
            items.fold("GET", "/staff/ben.day").as_deref(),
            Some("/staff/:id")
        );
    }

    /// One address of an older site has all its pages, and a list has a filter.
    #[test]
    fn a_parameter_that_picks_the_screen_is_told_from_a_filter() {
        let page = |path: &str, inside: &str| {
            let text = format!("Read all about {path}. ").repeat(12);
            row(
                "Document",
                path,
                "text/html",
                &format!("<main>{inside}</main><p>{text}</p>"),
            )
        };
        let form = |to: &str, name: &str| {
            format!("<form method=post action='{to}'><input name={name}></form>")
        };
        let rows = [
            page("/office.php?page=about", "<h1>About</h1>"),
            page("/office.php?page=keys", &form("?page=keys", "door")),
            page("/office.php?page=people", &form("?page=people", "since")),
            page("/rooms?type=small", "<table class=rooms></table>"),
            page("/rooms?type=large", "<table class=rooms></table>"),
            page("/rooms?page=2", "<table class=rooms></table>"),
        ];
        let site = read_site(&rows, SITE);
        let expected = ("/office.php".to_owned(), "page".to_owned());
        assert_eq!(site.screens, BTreeSet::from([expected]));
        let mut forms = lines(&rows);
        forms.retain(|line| line.contains(" form "));
        assert_eq!(
            forms,
            [
                "POST /office.php?page=keys form door",
                "POST /office.php?page=people form since",
            ]
        );
    }

    /// Two forms of a settings page, and three that are on three pages.
    #[test]
    fn forms_of_other_places_stay_their_own_calls() {
        let form =
            |path: &str| format!("<form method=post action='{path}'><input name=title></form>");
        let rows = [
            row(
                "Document",
                "/a",
                "text/html",
                &(form("/admin/teams/new") + &form("/admin/beds/new")),
            ),
            row("Document", "/b", "text/html", &form("/admin/tools/new")),
        ];
        assert_eq!(lines(&rows).len(), 3);
    }

    #[test]
    fn pages_that_are_built_alike_are_one_call() {
        let page = |body: &str, class: &str| {
            format!(
                "<div class='{class} price'><h1>{body}</h1><p>{}</p></div>",
                format!("{body} is a fine plant. ").repeat(12)
            )
        };
        let rows = [
            row(
                "Document",
                "/bulbs/red-tulip",
                "text/html",
                &page("Tulip", "bulb"),
            ),
            row(
                "Document",
                "/bulbs/blue-iris",
                "text/html",
                &page("Iris", "bulb"),
            ),
            row(
                "Document",
                "/bulbs/wild-garlic",
                "text/html",
                &page("Garlic", "bulb"),
            ),
            row(
                "Document",
                "/bulbs/how-to-plant",
                "text/html",
                &page("How to", "guide steps author"),
            ),
        ];
        let items = read_site(&rows, SITE).items;
        assert_eq!(
            items.fold("GET", "/bulbs/blue-iris").as_deref(),
            Some("/bulbs/:id")
        );
        // It is built otherwise.
        assert_eq!(items.fold("GET", "/bulbs/how-to-plant"), None);
    }

    /// A plain word in the middle of an address is the name of an item when the pages behind it
    /// are alike, and then in each call that goes on behind it. The parts of an admin are not.
    #[test]
    fn the_name_of_a_section_in_an_address_is_an_item() {
        let page = |path: &str, main: &str| {
            let more = format!("{path} has a lot to say. ").repeat(20);
            let html = format!("<body class=frame><main>{main}<p>{more}</p></main></body>");
            row("Document", path, "text/html", &html)
        };
        let form = |path: &str, fields: &[&str]| {
            let fields = fields.iter().map(|name| format!("<input name={name}>"));
            let fields: String = fields.collect();
            format!("<form method=post action='{path}'>{fields}</form>")
        };
        let post = |section: &str, id: u32, open: bool| {
            let path = format!("/r/{section}/{id}");
            let form = form(&format!("{path}/comments"), &["text"]);
            let form = if open { &*form } else { "" };
            page(
                &path,
                &format!("<article class='post card'>{form}</article>"),
            )
        };
        let refused = |path: &str| {
            let mut refused = (*row("Document", path, "text/html", "")).clone();
            refused.status = Some(403);
            Arc::new(refused)
        };
        let thing = |path: &str, labels: &[&str]| {
            let labels = labels
                .iter()
                .map(|label| format!("<dt>{label}</dt><dd>a</dd>"));
            let labels: String = labels.collect();
            page(
                path,
                &format!("<div class='thing sheet'><dl>{labels}</dl></div>"),
            )
        };
        let admin = |kind: &str, fields: &[&str]| {
            let path = format!("/admin/{kind}/7");
            page(&path, &form(&path, fields))
        };
        let rows = [
            post("news", 9, true),
            post("books", 12, true),
            post("music", 4, true),
            // One that is closed has no form, and one of another section is closed too.
            post("books", 5, false),
            post("films", 8, false),
            page(
                "/r/rules/1",
                "<table class='rules list'><th>Rule</th></table>",
            ),
            admin("users", &["name", "role"]),
            refused("/r/invoices/2"),
            refused("/r/music/7"),
            refused("/desk/users/7"),
            refused("/desk/orders/9"),
            refused("/desk/coupons/1"),
            thing("/shop/order/1", &["Total", "Paid by"]),
            thing("/shop/message/2", &["From", "Subject"]),
            thing("/shop/ticket/3", &["Seat", "Row"]),
            admin("orders", &["state"]),
            admin("plants", &["title", "price"]),
        ];
        let items = read_site(&rows, SITE).items;
        let get = |path: &str| items.fold("GET", path);
        for section in ["news", "films", "never-seen"] {
            let folded = get(&format!("/r/{section}/3"));
            assert_eq!(folded.as_deref(), Some("/r/:id/3"), "{section}");
        }
        assert_eq!(
            items.fold("POST", "/r/books/12/comments").as_deref(),
            Some("/r/:id/12/comments")
        );
        // Built otherwise, refused, or no code behind the word.
        for path in [
            "/r/rules/1",
            "/r/invoices/2",
            "/r/archive/all",
            "/admin/users/7",
            "/admin/orders/7",
            "/desk/users/7",
            "/desk/orders/9",
            "/shop/order/1",
            "/shop/ticket/3",
        ] {
            assert_eq!(get(path), None, "{path}");
        }
        for path in [
            "/admin/users/7",
            "/r/archive/all/comments",
            "/r/news/all/comments",
        ] {
            assert_eq!(items.fold("POST", path), None, "{path}");
        }
    }

    /// Three forms of one page that do the same to three things are three calls.
    #[test]
    fn forms_for_other_things_with_other_numbers_are_no_list() {
        let form = |path: &str| {
            format!("<form method=post action='{path}'><input type=hidden name=csrf></form>")
        };
        let page = [
            "/account/addresses/3/delete",
            "/account/cards/8/delete",
            "/account/sessions/5/delete",
        ]
        .map(form)
        .concat();
        assert_eq!(
            lines(&[row("Document", "/account", "text/html", &page)]).len(),
            3
        );
    }

    /// The texts of an area have another list or note in them. What has a form, another table or
    /// is refused is another call, and so are the pages of the main menu.
    #[test]
    fn the_texts_of_an_area_are_one_call_and_what_differs_is_its_own() {
        let page = |path: &str, own: &str| {
            let html = format!(
                "<html><head><script src='/site.js?v=1'></script></head><body class='wrap'>\
                 <nav class='menu top'><form action='/find'><input name=q></form></nav>\
                 <main class=column>{own}<p>{}</p></main></body></html>",
                format!("What {path} says. ").repeat(20)
            );
            row("Document", path, "text/html", &html)
        };
        let text = |name: &str, more: &str| {
            let own = format!("<article class='text dated'><h1>{name}</h1>{more}</article>");
            page(&format!("/texts/{name}"), &own)
        };
        let table = |path: &str, columns: &str| page(path, &format!("<table>{columns}</table>"));
        let mut refused = (*row("Document", "/texts/for-us", "text/html", "")).clone();
        refused.status = Some(403);
        let rows = [
            text("moving-in", ""),
            text("the-water", "<ul><li>one<li>two</ul>"),
            text("the-heating", "<div class=note>Mind the tap</div>"),
            text(
                "a-broken-lift",
                "<ol><li>one</ol><blockquote>So.</blockquote>",
            ),
            text(
                "ask-us",
                "<form method=post action='/texts/ask-us'><input name=body></form>",
            ),
            Arc::new(refused),
            page("/", "<div class=cards></div>"),
            table("/desk/keys", "<th>Key<th>Door</th>"),
            table("/desk/rooms", "<th>Room</th><th>Size</th>"),
            table("/desk/people", "<th>Name</th><th>Since</th>"),
        ];
        let items = read_site(&rows, SITE).items;
        for name in ["moving-in", "the-heating", "never-seen"] {
            let path = format!("/texts/{name}");
            assert_eq!(
                items.fold("GET", &path).as_deref(),
                Some("/texts/:id"),
                "{name}"
            );
        }
        for path in [
            "/texts/ask-us",
            "/texts/for-us",
            "/desk/keys",
            "/desk/rooms",
        ] {
            assert_eq!(items.fold("GET", path), None, "{path}");
        }
    }

    /// Five answers with the same fields are the texts of an area. Three are lists of one
    /// thing, and what stands behind the root of an API is a place of its own.
    #[test]
    fn answers_with_the_same_fields_are_one_call_when_there_are_many() {
        let answer = |path: String| {
            let text = r#"{"title":"a","body":"b","changed":{"by":"c"}}"#;
            row("Fetch", &path, "application/json", text)
        };
        let of = |folder: &str, names: &[&str]| -> Vec<Arc<StoredRequest>> {
            let paths = names.iter().map(|name| format!("{folder}/{name}"));
            paths.map(answer).collect()
        };
        let many = ["roof", "lift", "water", "bins", "post"];
        let folded =
            |rows: &[Arc<StoredRequest>], path: &str| read_site(rows, SITE).items.fold("GET", path);
        assert_eq!(
            folded(&of("/api/texts", &many), "/api/texts/lift").as_deref(),
            Some("/api/texts/:id")
        );
        assert_eq!(
            folded(&of("/api/texts", &many[..4]), "/api/texts/lift"),
            None
        );
        assert_eq!(folded(&of("/api", &many), "/api/lift"), None);
        assert_eq!(folded(&of("/api/v2", &many), "/api/v2/lift"), None);
    }

    /// A page the server wrote answers with data. The frame of a page that a script fills in
    /// is the same for each address.
    #[test]
    fn a_page_that_the_server_wrote_is_a_call_too() {
        let written = |of: &str| format!("<h1>{of}</h1><p>{}</p>", "a bed of roses ".repeat(20));
        let frame = format!("<div id=root></div><script>{}</script>", "x();".repeat(200));
        let rows = [
            row("Document", "/beds/1", "text/html", &written("one")),
            row("Document", "/beds/2", "text/html", &written("two")),
            row("Document", "/again", "text/html", &written("two")),
            row("Document", "/spa", "text/html", &frame),
        ];
        assert_eq!(
            lines(&rows),
            ["GET /beds/1 page r/beds/1", "GET /beds/2 page r/beds/2"]
        );
    }
}
