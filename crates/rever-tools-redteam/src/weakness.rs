//! When two findings are about one weakness: one place where the site has to be repaired,
//! which is an endpoint and what is wrong with it.
//!
//! Both are read from what a session writes (`METHOD /path` and the kind in the title, the
//! tags) or from the endpoint of a machine check. What is not clear stays two, for a finding
//! that is lost is worse than one that is there twice, but [`Same::Maybe`] says so: whoever
//! recorded it is asked.

use std::collections::{BTreeSet, HashSet};
use std::sync::{LazyLock, Mutex, PoisonError};

use regex::Regex;
use rever_analysis::endpoint_template::fold_items;
use rever_analysis::source_scan::Templates;
use rever_scope::findings_dedupe::{DedupableFinding, title_without_param};
use rever_scope::findings_scope::origin_of;
use serde_json::Value;

use crate::findings::check_for;
use crate::fix_hints::fix_hint;

/// The pattern with `\b` and `\w` as ASCII, so that Hangul next to a word ends it.
fn regex(pattern: &str) -> Regex {
    let ascii = pattern
        .replace(r"\b", r"(?-u:\b)")
        .replace(r"\w", "[0-9A-Za-z_]");
    Regex::new(&ascii).expect("built-in pattern compiles")
}

type Kinds = LazyLock<Vec<(&'static str, Regex)>>;

fn compiled(patterns: &[(&'static str, &str)]) -> Vec<(&'static str, Regex)> {
    let compile = |(kind, pattern): &(&'static str, &str)| (*kind, regex(pattern));
    patterns.iter().map(compile).collect()
}

/// What is wrong. Two findings must name the same of these, all of them: "SSRF that reads
/// local files" may be another one than "SSRF". They are looked for in the [`plain`] text.
static CAUSES: Kinds = LazyLock::new(|| {
    compiled(&[
        (
            "nosqli",
            r"\bno ?sql.{0,12}(?:inject|인젝션|주입)|\bno ?sqli\b",
        ),
        ("sqli", r"\bsql.{0,3}(?:inject|인젝션|주입)|\bsqli\b"),
        (
            "cmdi",
            r"command.?inject|\bcmdi\b|(?:명령어?|커맨드).{0,4}(?:주입|인젝션)",
        ),
        (
            "ssti",
            r"template.?inject|\bssti\b|템플릿.{0,3}(?:주입|인젝션)",
        ),
        ("xxe", r"\bxxe\b|external.?entit|외부 ?(?:엔티티|개체)"),
        (
            "ssrf",
            r"\bssrf\b|server.?side.?request.?forg|서버.{0,5}요청 ?위조",
        ),
        ("deserialization", r"deseriali[sz]|역직렬화"),
        (
            "pathwrite",
            r"\bpath ?write\b|arbitrary.?file.?write|임의 ?파일 ?쓰기",
        ),
        (
            "lfi",
            r"\blfi\b|(?:path|directory).?traversal|local.?file.?(?:incl|read)|(?:경로|디렉터리|디렉토리) ?(?:조작|탐색|순회)",
        ),
        (
            "crlf",
            r"\bcrlf\b|response.?split|(?:http|response).?header.?inject|응답 ?헤더 ?(?:인젝션|주입)",
        ),
        ("cache_poison", r"cache.?poison|캐시 ?(?:포이즈닝|오염)"),
        (
            "host_header",
            r"host.?header|\bhost ?헤더|호스트 ?헤더|x forwarded host",
        ),
        ("oauth_redirect", r"redirect uri"),
        ("oauth_pkce", r"\bpkce\b"),
        ("open_redirect", r"open.?redirect|오픈 ?리다이렉"),
        ("cors", r"\bcors\b|access.?control.?allow.?origin|\bacao\b"),
        (
            "csrf",
            r"\bcsrf\b|\bxsrf\b|cross.?site.?request.?forg|사이트 ?간 요청 ?위조",
        ),
        (
            "xss_stored",
            r"(?:stored|persistent|저장형).{0,12}(?:\bxss\b|cross.?site.?script|스크립트)|\bxss\b.{0,3}stored",
        ),
        ("xss_dom", r"\bdom\b.{0,8}\bxss\b|\bxss\b.{0,3}\bdom\b"),
        ("xss", r"\bxss\b|cross.?site.?script"),
        (
            "cswsh",
            r"\bcswsh\b|cross.?site.?websocket|(?:websocket|웹소켓).{0,40}origin|origin.{0,40}(?:websocket|웹소켓)",
        ),
        ("smuggling", r"smuggl|\bdesync\b|스머글링"),
        (
            "race",
            r"\brace\b|\btoctou\b|경쟁 ?(?:조건|상태)|레이스 ?컨디션",
        ),
        (
            "reuse",
            r"\breuse\b|duplicate.?submi|중복 ?(?:적용|접수|제출|사용)",
        ),
        (
            "price",
            r"price.?(?:tamper|manip)|(?:가격|단가|금액|요금|비용|총액) ?(?:변조|조작)",
        ),
        (
            "amount",
            r"negative.{0,3}(?:quantity|amount|value|price|total|number)|음수 ?(?:수량|금액|값|가격|개수)",
        ),
        (
            "mass_assignment",
            r"mass.?assign|over.?posting|auto.?binding|대량 ?할당|매스 ?어사인",
        ),
        (
            "step_skip",
            r"payment.{0,8}(?:bypass|skip)|(?:step|stage|workflow).{0,8}(?:bypass|skip)|결제.{0,8}(?:우회|없이|생략)|단계 ?(?:우회|생략|건너)",
        ),
        (
            "rate_limit",
            r"rate.?limit|brute.?force|무차별 ?대입|(?:시도|로그인 ?횟수|속도|요청 ?수).{0,8}제한|요청 ?제한|\blimit.{0,10}reset|(?:한도|횟수).{0,6}초기화",
        ),
        ("file_upload", r"(?:file|unrestricted).?upload|파일 ?업로드"),
        (
            "session_end",
            r"after.{0,10}log ?out|로그아웃 ?(?:후|뒤|해도|이후)|session.?(?:invalidation|revocation)|(?:session|token|세션|토큰).{0,30}(?:still valid|not revoked|not invalidated|유효(?:[^성]|$)|폐기되지|무효화되지)",
        ),
        ("cleartext", r"clear ?text|평문.{0,12}(?:전송|노출)"),
        ("graphql_introspection", r"introspection|인트로스펙션"),
        ("graphql_batching", r"\bbatching\b|\balias(?:es)?\b|별칭"),
        ("graphql_depth", r"\bdepth\b|깊이 ?제한"),
        ("size_limit", r"(?:size|length).?limit|(?:용량|크기) ?제한"),
        ("enumeration", r"enumerat|(?:사용자|계정|아이디) ?열거"),
        (
            "default_login",
            r"default.?(?:cred|password|account)|기본 ?(?:관리자 ?)?(?:계정|비밀번호)",
        ),
    ])
});

/// A cause that comes with another one and says less: a stored XSS is also an XSS.
const IMPLIED: [(&str, &str); 6] = [
    ("nosqli", "sqli"),
    ("pathwrite", "lfi"),
    ("cache_poison", "host_header"),
    ("oauth_redirect", "open_redirect"),
    ("xss_stored", "xss"),
    ("xss_dom", "xss"),
];

/// What a finding without a cause is about, the first that fits: these words also stand in
/// the tags of findings that do name their cause.
static EFFECTS: Kinds = LazyLock::new(|| {
    compiled(&[
        ("idor", r"\bidor\b|\bbola\b|broken.?object"),
        (
            "access_control",
            r"\bbfla\b|broken.?(?:access|function)|access.?control|(?:stale|unauthori[sz]ed).?access|\brevocation\b|(?:권한|소속|소유자?).{0,8}(?:누락|미검증|미회수|우회|상승)",
        ),
        ("broken_auth", r"broken.?auth|auth.?bypass|\bno ?auth\b"),
        (
            "verbose_error",
            r"verbose.?error|stack.?trace|스택 ?(?:트레이스|추적)|오류.{0,12}스택",
        ),
        (
            "data_exposure",
            r"excessive.?data|data.?exposure|과다 ?노출",
        ),
        (
            "info_leak",
            r"info(?:rmation)?.?(?:leak|disclos)|credentials?.{0,3}(?:leak|expos)|정보 ?(?:노출|유출)",
        ),
    ])
});

/// An address or a path in a text, up to its query: `/ssrf-test` names no weakness.
static PLACES: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"(?i)(?:https?|wss?)://[^\s?]*|(^|[\s(`"'\[])/[^\s?]*"#));

/// "(not a race)": the finding says what it is not.
static DENIED: LazyLock<Regex> = LazyLock::new(|| regex(r"\((?:[^()]*아님|not )[^()]*\)"));

/// The text in lower case, with a space for each `-` and `_`, and without its paths.
fn plain(text: &str) -> String {
    let text = PLACES.replace_all(text, "${1} ").to_lowercase();
    let text = text.replace(['_', '-'], " ");
    DENIED.replace_all(&text, " ").into_owned()
}

/// The names of the known kinds, for who records a finding: a word from this list says more
/// than a title in other words each time.
pub fn names() -> Vec<&'static str> {
    let causes = CAUSES.iter().map(|(kind, _)| *kind);
    let effects = EFFECTS.iter().map(|(kind, _)| *kind);
    causes.chain(effects).chain(["other"]).collect()
}

/// The kinds of weakness a finding names. Empty when it names none of the known ones.
pub fn kinds(f: &DedupableFinding) -> BTreeSet<&'static str> {
    if f.category == "endpoint" {
        return BTreeSet::new();
    }
    // Who recorded it picked the name from the list.
    let picked = field(f, "kind").filter(|kind| *kind != "other");
    if let Some(kind) = names().into_iter().find(|name| picked == Some(name)) {
        return BTreeSet::from([kind]);
    }
    let text = plain(&format!("{} {}", title_without_param(f), f.tags.join(" ")));
    let named = |all: &Kinds| {
        let named = all.iter().filter(|(_, pattern)| pattern.is_match(&text));
        named.map(|(kind, _)| *kind).collect::<Vec<_>>()
    };
    let mut kinds: BTreeSet<_> = named(&CAUSES).into_iter().collect();
    // The check reports three things about a socket. This one shows in what it saw: the
    // server completed the handshake of another site.
    if field(f, "machineCheck") == Some("websocket") && f.body.contains(r#""completed": true"#) {
        kinds.insert("cswsh");
    }
    for (kind, implied) in IMPLIED {
        if kinds.contains(kind) {
            kinds.remove(implied);
        }
    }
    // An upload is the place of the other cause, or it is accepted from anybody.
    if kinds.len() > 1 {
        kinds.remove("file_upload");
    }
    if kinds.iter().all(|kind| *kind == "file_upload") {
        kinds.extend(named(&EFFECTS).first());
    }
    kinds
}

/// The kinds that lead a finding: the causes its title names, or its tags, and then the effects
/// in the same order. A cause of a tag has to have a text for its repair to hide the title.
/// Of two findings that became one the title is of the one that leads, and the tags are of both.
pub fn leading(f: &DedupableFinding) -> BTreeSet<&'static str> {
    let title = DedupableFinding {
        tags: Vec::new(),
        ..f.clone()
    };
    let (named, all) = (kinds(&title), kinds(f));
    let effect = |kind: &&str| EFFECTS.iter().any(|(effect, _)| effect == kind);
    let repaired = |kind: &&str| fix_hint(&check_for(kind)).is_some();
    let cause = !all.iter().any(effect) && all.iter().any(repaired);
    if named.is_empty() || (cause && named.iter().all(effect)) {
        all
    } else {
        named
    }
}

/// Kinds that are repaired at one place of an endpoint. Every session has its own word for
/// "nobody checks who asks here", and for "the server takes what it should work out itself".
const ONE_REPAIR: [&[&str]; 2] = [
    &["access_control", "broken_auth", "idor"],
    &["mass_assignment", "price"],
];

/// Kinds that say that an answer tells too much. Two of them at one endpoint can be one field
/// that is too many or two.
const TELLS: [&str; 3] = ["data_exposure", "info_leak", "verbose_error"];

/// Kinds that are about who asks. The method and the path say where they are repaired, and
/// which field a session names with them says nothing.
const WHO_ASKS: [&str; 4] = ["access_control", "broken_auth", "csrf", "session_end"];

/// Kinds that say how a rule of the site is got around. Which of them it is depends on who
/// looks: a coupon taken twice is "reuse" or "a race", a role in the body "mass assignment"
/// or "access control". Two of them at one endpoint can be one weakness.
const RULES: [&str; 11] = [
    "access_control",
    "amount",
    "broken_auth",
    "enumeration",
    "idor",
    "mass_assignment",
    "price",
    "race",
    "reuse",
    "session_end",
    "step_skip",
];

/// Kinds that are about the whole call: which of its fields a session names says nothing.
const OF_THE_CALL: [&str; 14] = [
    "access_control",
    "broken_auth",
    "csrf",
    "data_exposure",
    "enumeration",
    "idor",
    "info_leak",
    "mass_assignment",
    "race",
    "rate_limit",
    "reuse",
    "session_end",
    "step_skip",
    "verbose_error",
];

/// Kinds that say whose data a call gives away. One session writes that it does not ask who
/// calls, the next one what it shows.
const WHOSE: [&str; 7] = [
    "access_control",
    "broken_auth",
    "data_exposure",
    "enumeration",
    "idor",
    "info_leak",
    "mass_assignment",
];

/// Whether `kinds` say that nobody checks who asks, and nothing else.
pub(crate) fn is_about_rights(kinds: &BTreeSet<&str>) -> bool {
    !kinds.is_empty() && kinds.iter().all(|kind| ONE_REPAIR[0].contains(kind))
}

/// Whether two sets of kinds are repaired at one place. `None` when one of them is empty.
pub(crate) fn one_repair(a: &BTreeSet<&str>, b: &BTreeSet<&str>) -> Option<Same> {
    let same = |a: &str, b: &str| {
        a == b
            || ONE_REPAIR
                .iter()
                .any(|kinds| kinds.contains(&a) && kinds.contains(&b))
    };
    let found = |kinds: &BTreeSet<&str>, others: &BTreeSet<&str>| {
        let named = |kind: &&&str| others.iter().any(|other| same(kind, other));
        kinds.iter().filter(named).count()
    };
    if a.is_empty() || b.is_empty() {
        return None;
    }
    // "XSS" says less than "stored XSS", so it can be the same one.
    let less = |a: &BTreeSet<&str>, b: &BTreeSet<&str>| {
        let mut pairs = IMPLIED.iter();
        pairs.any(|(kind, implied)| a.contains(kind) && b.contains(implied))
    };
    Some(match (found(a, b), found(b, a)) {
        (0, _) if less(a, b) || less(b, a) => Same::Maybe,
        (0, _) if a.union(b).all(|kind| RULES.contains(kind)) => Same::Maybe,
        (0, _) if a.union(b).all(|kind| WHOSE.contains(kind)) => Same::Maybe,
        (0, _) if a.union(b).all(|kind| TELLS.contains(kind)) => Same::Maybe,
        (0, _) => Same::No,
        (of_a, of_b) if of_a == a.len() && of_b == b.len() => Same::Yes,
        // One of them names something else too.
        _ => Same::Maybe,
    })
}

/// Whether a session means the kind `check` with its `word`: "sql injection" is `sqli`.
pub fn means(word: &str, check: &str) -> bool {
    with_kinds(word, check, |word, check| {
        one_repair(word, check) == Some(Same::Yes)
    })
}

/// Whether `word` names the kind `check` itself: "access control" is repaired where `idor` is, and
/// says less.
pub fn is_just(word: &str, check: &str) -> bool {
    with_kinds(word, check, |word, check| !word.is_empty() && word == check)
}

fn with_kinds(
    word: &str,
    check: &str,
    ask: impl Fn(&BTreeSet<&str>, &BTreeSet<&str>) -> bool,
) -> bool {
    let of = |word: &str| DedupableFinding {
        category: "vuln".to_owned(),
        tags: vec![word.to_owned()],
        ..DedupableFinding::default()
    };
    ask(&kinds(&of(word)), &kinds(&of(check)))
}

/// Kinds that leave open what they are about: no limit on the text or on the picture, a
/// password that is sent or that is kept in cleartext, no limit on the codes somebody tries
/// or on the messages somebody has sent, a slip or a code that is used twice.
const VAGUE: [&str; 5] = [
    "cleartext",
    "rate_limit",
    "reuse",
    "session_end",
    "size_limit",
];

static LOGOUT: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)(?:log|sign)[ _-]?out|로그아웃"));

/// The words of the title when its kind alone does not say what the weakness is. Two of
/// these are one only when they say the same.
fn vague_words(f: &DedupableFinding, kinds: &BTreeSet<&str>) -> BTreeSet<String> {
    // What a logout has to end is clear.
    let vague = |kind: &&str| {
        VAGUE.contains(kind) && !(*kind == "session_end" && LOGOUT.is_match(&f.title))
    };
    if !kinds.iter().any(vague) {
        return BTreeSet::new();
    }
    let title = plain(&f.title);
    let words = title.split(|c: char| !c.is_alphanumeric());
    let words = words.filter(|word| !word.is_empty());
    words.map(str::to_owned).collect()
}

/// What a title says, to compare it with another one: its words, and those that are not in
/// Latin letters as their pairs of letters, since Korean writes a particle behind the word.
fn said(title: &str) -> BTreeSet<String> {
    let text = plain(&METHOD.replace_all(title, " "));
    let mut said = BTreeSet::new();
    for word in text.split(|c: char| !c.is_alphanumeric()) {
        let letters: Vec<char> = word.chars().collect();
        if word.is_ascii() || letters.len() < 3 {
            said.extend((!word.is_empty()).then(|| word.to_owned()));
        } else {
            said.extend(
                letters
                    .windows(2)
                    .map(|pair| pair.iter().collect::<String>()),
            );
        }
    }
    said
}

fn field<'a>(f: &'a DedupableFinding, key: &str) -> Option<&'a str> {
    f.extra.get(key).and_then(Value::as_str)
}

static METHOD: LazyLock<Regex> =
    LazyLock::new(|| regex(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"));

/// `METHOD /path` or `METHOD https://host/path`, without the query. Behind an arrow the
/// method can be left out: `PUT /me/name → /tools/{id}`.
static ENDPOINT: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r#"(?:\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) +|(?:→|⇒|->|=>) *)((?:https?|wss?)://[^/\s]+)?(/[^\s?#`"]*)"#,
    )
});

/// What stands between the two endpoints of one weakness: the text goes in at the first one
/// and comes out at the second one. The second one can also stand in brackets.
static LEADS_TO: LazyLock<Regex> = LazyLock::new(|| regex(r"→|⇒|->|=>|\([^()]*$"));

/// A second path behind the first: `GET /search, /plants`.
static SEVERAL: LazyLock<Regex> =
    LazyLock::new(|| regex(r"[A-Z] +/[^\s?]*?(?:[,&+와과]| [&+]| and| or| 및) */[A-Za-z0-9_]"));

/// The path without the punctuation of the sentence around it. A bracket that the path
/// does not open, or does not close, is of the sentence too.
fn bare(path: &str) -> &str {
    let mut end = path.len();
    let mut open = Vec::new();
    for (at, c) in path.char_indices() {
        match c {
            '(' | '[' => open.push(at),
            ')' | ']' if open.pop().is_none() => {
                end = at;
                break;
            }
            _ => {}
        }
    }
    path[..open.first().copied().unwrap_or(end)].trim_end_matches([':', '.', ',', ';', '\''])
}

/// A Korean particle right behind a path: `/search에서`.
static PARTICLE: LazyLock<Regex> = LazyLock::new(|| regex(r"([^/\p{Hangul}])\p{Hangul}+$"));

/// A value left open in a path: `{id}`, `<id>`, `[id]`, `:id` or `*`.
static OPEN: LazyLock<Regex> =
    LazyLock::new(|| regex(r"\{[^{}/]*\}|<[^<>/]*>|\[[^\[\]/]*\]|/:[A-Za-z_][\w-]*|/\*"));

/// `path` as the address of a call has it: `/plants/장미` is `/plants/%EC%9E%A5%EB%AF%B8`.
fn escaped(path: String) -> String {
    if path.is_ascii() {
        return path;
    }
    let Ok(mut url) = url::Url::parse("http://localhost/") else {
        return path;
    };
    url.set_path(&path);
    url.path().to_owned()
}

/// The path with its ids, keys and open values as `:id`, and without empty segments.
fn folded(path: &str) -> String {
    let path = OPEN.replace_all(path, |found: &regex::Captures| {
        if found[0].starts_with('/') {
            "/:id"
        } else {
            ":id"
        }
    });
    let segments = path.split('/').filter(|part| !part.is_empty());
    let segments: Vec<&str> = segments.collect();
    fold_items(&escaped(format!("/{}", segments.join("/"))))
}

/// What the running scan knows of the addresses of its site: those with the name of an item in
/// them (`/category/news/feed/` of WordPress, `/c/support/9` of Discourse), and the paths that it
/// saw and that are one of these.
#[derive(Default)]
struct Known {
    items: Templates,
    seen: HashSet<String>,
}

static KNOWN: LazyLock<Mutex<Known>> = LazyLock::new(Mutex::default);

/// Takes in what the running scan learned: `/feed/garden` and `/feed/kitchen` are one call, and
/// nothing in the words says so. `seen` are the paths of the site that are such an item.
pub fn know_items(items: Templates, seen: impl IntoIterator<Item = String>) {
    let seen = seen
        .into_iter()
        .map(|path| path.trim_end_matches('/').to_owned());
    *KNOWN.lock().unwrap_or_else(PoisonError::into_inner) = Known {
        items,
        seen: seen.collect(),
    };
}

/// The path of a call with its items folded, and the kind of address it looks like when that
/// is not sure: `/feed/export` can be one more section or something else.
fn placed(method: &str, path: &str) -> (String, Option<String>) {
    let known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
    let path = path.trim_end_matches('/');
    let alone = folded(path);
    let Some(kind) = known.items.fold(method, path).map(|kind| folded(&kind)) else {
        return (alone, None);
    };
    let sure = kind == alone || known.seen.contains(&escaped(path.to_owned()));
    match sure {
        true => (kind, None),
        false => (alone, Some(kind)),
    }
}

/// Host and port of an address. One computer has several loopback names, and a socket has
/// the host of its page.
fn host_of(url: &url::Url) -> Option<String> {
    let host = url.host_str()?.to_lowercase();
    let loopback = host == "localhost" || host == "[::1]" || host.starts_with("127.");
    let host = if loopback { "localhost" } else { &host };
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

/// An endpoint a finding names.
#[derive(Clone, Debug, PartialEq)]
struct Spot {
    /// `None` when the finding does not say it.
    method: Option<String>,
    path: String,
    /// The path of its address, when the title leaves a value of it open: `/plants/{code}`
    /// with the address `/plants/FERN-7` is the finding about `/plants/FERN-7`.
    example: Option<String>,
    /// The kind of address it can be one of, when that is not sure ([`placed`]).
    kind: Option<String>,
}

impl Spot {
    fn new(method: Option<&str>, path: &str) -> Self {
        let (path, kind) = placed(method.unwrap_or("GET"), path);
        Self {
            method: method.map(str::to_owned),
            path,
            example: None,
            kind,
        }
    }

    /// Whether it can be the same endpoint: one of them is maybe an item like the other one.
    fn can_be(&self, other: &Self) -> bool {
        let one_method = match (&self.method, &other.method) {
            (Some(method), Some(theirs)) => method == theirs,
            _ => true,
        };
        let kind = |spot: &Self| spot.kind.clone().unwrap_or_else(|| spot.path.clone());
        one_method && (self.kind.is_some() || other.kind.is_some()) && kind(self) == kind(other)
    }

    fn is(&self, other: &Self) -> bool {
        let one_method = match (&self.method, &other.method) {
            (Some(method), Some(theirs)) => method == theirs,
            _ => true,
        };
        let paths = |spot: &Self| [Some(spot.path.clone()), spot.example.clone()];
        let theirs = paths(other);
        one_method
            && paths(self)
                .iter()
                .any(|path| path.is_some() && theirs.contains(path))
    }
}

/// The endpoints in a title, when they are of one weakness, and the host it names.
fn titled(title: &str) -> Option<(Vec<Spot>, Option<String>)> {
    let mut spots: Vec<Spot> = Vec::new();
    let (mut host, mut end) = (None, 0);
    for hit in ENDPOINT.captures_iter(title) {
        let whole = hit.get(0)?;
        // An arrow is of the match when the path behind it has no method.
        let between = &title[end..whole.start()];
        let led = hit.get(1).is_none() || LEADS_TO.is_match(between);
        let path = PARTICLE.replace(bare(&hit[3]), "${1}");
        let spot = Spot::new(hit.get(1).map(|method| method.as_str()), bare(&path));
        host = host.or(hit.get(2).map(|host| host.as_str().to_owned()));
        end = whole.end();
        if spots.iter().any(|known| known.is(&spot)) {
            continue;
        }
        if !spots.is_empty() && !led {
            return None;
        }
        spots.push(spot);
    }
    let methods = METHOD.find_iter(title);
    let known = |method: &str| {
        spots
            .iter()
            .any(|spot| spot.method.as_deref() == Some(method))
    };
    let another =
        methods.into_iter().any(|method| !known(method.as_str())) || SEVERAL.is_match(title);
    (!another && !spots.is_empty()).then_some((spots, host))
}

/// The endpoint a finding is about, or the two of a text that goes in at one of them and
/// comes out at the other one.
#[derive(Clone, Debug, PartialEq)]
pub struct Place {
    /// The host in its title or its address. `None` when it has neither.
    host: Option<String>,
    /// The site it was recorded on: the domain, without the name of a host in it.
    site: Option<String>,
    spots: Vec<Spot>,
    /// What else it names: where the effect shows, in the title or as its address.
    others: Vec<Spot>,
}

/// A path in a title, with or without its method.
static PATHS: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"(?:^|[\s(`"'\[→>])(/[A-Za-z0-9_{<:\[][^\s?#`"]*)"#));

impl Place {
    /// `None` when the finding names no endpoint, or several of which each is weak.
    pub fn of(f: &DedupableFinding) -> Option<Self> {
        let checked = field(f, "machineEndpoint").and_then(|endpoint| endpoint.split_once(' '));
        let url = field(f, "url").and_then(|url| url::Url::parse(url).ok());
        let spot = Spot::new;
        let (mut spots, host) = match (checked, titled(&f.title)) {
            (Some((method, path)), _) => (vec![spot(Some(method), path)], None),
            (None, Some(titled)) => titled,
            // Without a method in the title it is the endpoint of its address.
            (None, None) if METHOD.is_match(&f.title) => return None,
            (None, None) => (vec![spot(None, url.as_ref()?.path())], None),
        };
        if let Some(real) = url.as_ref().map(|url| folded(url.path())) {
            for spot in &mut spots {
                let (open, real_parts) = (spot.path.split('/'), real.split('/'));
                let fits = open.clone().count() == real_parts.clone().count()
                    && open.zip(real_parts).all(|(o, r)| o == ":id" || o == r);
                spot.example = Some(real.clone()).filter(|real| fits && *real != spot.path);
            }
        }
        let paths = PATHS.captures_iter(&f.title).map(|hit| {
            let path = PARTICLE.replace(bare(&hit[1]), "${1}");
            bare(&path).to_owned()
        });
        let address = url.as_ref().map(|url| url.path().to_owned());
        let mut others: Vec<Spot> = Vec::new();
        for path in paths.chain(address) {
            let other = spot(None, &path);
            let known = |all: &[Spot]| all.iter().any(|known| known.is(&other));
            if !known(&spots) && !known(&others) {
                others.push(other);
            }
        }
        let named = host.and_then(|host| url::Url::parse(&host).ok()).or(url);
        let site = named.as_ref().and_then(|url| origin_of(Some(url.as_str())));
        Some(Self {
            host: named.as_ref().and_then(host_of),
            site: site.or_else(|| field(f, "origin").map(str::to_owned)),
            spots,
            others,
        })
    }

    /// The path of its first endpoint.
    pub fn path(&self) -> &str {
        self.spots.first().map_or("", |spot| spot.path.as_str())
    }

    pub fn is(&self, other: &Self) -> bool {
        self.meets(other) == Same::Yes
    }

    /// Whether the finding says it itself, and not only its address.
    pub fn is_named(&self) -> bool {
        self.spots.iter().any(|spot| spot.method.is_some())
    }

    /// The endpoint that a request went to.
    pub fn endpoint(method: &str, url: &str) -> Option<Self> {
        let url = url::Url::parse(url).ok()?;
        Some(Self {
            host: host_of(&url),
            site: origin_of(Some(url.as_str())),
            spots: vec![Spot::new(Some(&method.to_ascii_uppercase()), url.path())],
            others: Vec::new(),
        })
    }

    /// Whether a request went to an endpoint of this place. A value that a title leaves open
    /// is any value.
    pub fn has(&self, method: &str, url: &str) -> bool {
        let Some(at) = Self::endpoint(method, url) else {
            return false;
        };
        let fits = |own: &Spot, spot: &Spot| {
            let (mut open, mut real) = (own.path.split('/'), spot.path.split('/'));
            let one_method = own.method.is_none() || own.method == spot.method;
            let same = open
                .by_ref()
                .zip(real.by_ref())
                .all(|(o, r)| o == ":id" || o == r);
            one_method && same && own.path.split('/').count() == spot.path.split('/').count()
        };
        self.on_host_of(&at)
            && self
                .spots
                .iter()
                .any(|own| at.spots.iter().any(|spot| fits(own, spot)))
    }

    /// Whether they are two parts of one item: `/files/{id}` and `/files/{id}/thumb`.
    fn beside(&self, other: &Self) -> bool {
        let part_of = |item: &Spot, part: &Spot| {
            let rest = part.path.strip_prefix(item.path.as_str());
            item.path.ends_with("/:id")
                && item.method == part.method
                && rest.is_some_and(|rest| rest.starts_with('/') && !rest.contains(":id"))
        };
        let mut pairs = self
            .spots
            .iter()
            .flat_map(|one| other.spots.iter().map(move |other| (one, other)));
        self.on_host_of(other) && pairs.any(|(a, b)| part_of(a, b) || part_of(b, a))
    }

    /// Whether one of them only writes and the other one only reads.
    fn leads_to(&self, other: &Self) -> bool {
        let reads = |place: &Self| {
            let mut spots = place.spots.iter();
            spots.all(|spot| spot.method.as_deref() == Some("GET"))
        };
        self.on_host_of(other) && reads(self) != reads(other)
    }

    fn on_host_of(&self, other: &Self) -> bool {
        match (&self.host, &other.host) {
            (Some(host), Some(theirs)) => host == theirs,
            // One of them says no more than the site.
            _ => self.site == other.site,
        }
    }

    fn meets(&self, other: &Self) -> Same {
        let met = |spots: &[Spot], theirs: &[Spot]| {
            let met = |spot: &&Spot| theirs.iter().any(|other| spot.is(other));
            spots.iter().filter(met).count()
        };
        let ends = met(&self.spots, &other.others) + met(&self.others, &other.spots);
        let met = met(&self.spots, &other.spots);
        let near = |spot: &Spot| other.spots.iter().any(|theirs| spot.can_be(theirs));
        if !self.on_host_of(other) {
            Same::No
        } else if met + ends == 0 {
            // An address that only looks like the item of another one.
            match self.spots.iter().any(near) {
                true => Same::Maybe,
                false => Same::No,
            }
        } else if met == 0 {
            // One of them is about the endpoint where the other one shows.
            Same::Maybe
        } else if met < self.spots.len().min(other.spots.len()) {
            // The same text comes out at another endpoint, or another text at this one.
            Same::Maybe
        } else {
            Same::Yes
        }
    }
}

/// The parameter in the title: `?q=`, "`q` parameter", "q 파라미터", "param: q".
static PARAMS: LazyLock<[Regex; 3]> = LazyLock::new(|| {
    [
        regex(r#"[`'"]([A-Za-z_][\w.\[\]-]*)[`'"]\s*(?:param|field|파라미터|필드)"#),
        regex(r"\b([A-Za-z_][\w.\[\]-]*)\s*(?:파라미터|필드|(?:param|parameter|field)\b)"),
        regex(r#"\bparam(?:eter)?\s*[:=]?\s*[`'"]?([A-Za-z_][\w.\[\]-]*)"#),
    ]
});

static QUERY: LazyLock<Regex> = LazyLock::new(|| regex(r#"\?([^\s,)`"']+)"#));

/// Words next to "parameter" that are not its name.
const NO_NAME: [&str; 26] = [
    "a",
    "all",
    "an",
    "and",
    "any",
    "are",
    "as",
    "by",
    "each",
    "every",
    "for",
    "from",
    "hidden",
    "in",
    "is",
    "json",
    "no",
    "of",
    "on",
    "or",
    "query",
    "reflected",
    "the",
    "this",
    "via",
    "with",
];

/// The kinds that go in by a field. Their title says which one without the word
/// "parameter": "stored XSS in title".
const INJECTED: [&str; 6] = ["cmdi", "nosqli", "sqli", "ssti", "xss", "xss_stored"];

static FIELDS: LazyLock<[Regex; 2]> = LazyLock::new(|| {
    [
        regex(
            r#"\b(?:in|via|through) (?:the |a )?[`'"]?([A-Za-z_][\w.\[\]-]*)[`'"]?(?: field| parameter)?(?: *$|[,;:(]| \()"#,
        ),
        regex(
            r"(제목|본문|내용|댓글|이름|닉네임|별명|소개|주소|메모|검색어|파일명)(?:에|란|의|을|를| 필드| 입력)",
        ),
    ]
});

/// What "in" names besides a field.
const NO_FIELD: [&str; 5] = ["html", "page", "path", "query", "response"];

/// The parameter a finding is about, several of them as `a&b`.
fn param_of(f: &DedupableFinding, kinds: &BTreeSet<&str>) -> Option<String> {
    if let Some(known) = field(f, "param") {
        return Some(known.to_owned());
    }
    if let Some(query) = QUERY.captures(&f.title) {
        let name = |pair: &str| {
            let end = pair.find(|c: char| !c.is_ascii_alphanumeric() && !"_-.[]".contains(c));
            pair[..end.unwrap_or(pair.len())].to_owned()
        };
        let names: BTreeSet<String> = query[1].split('&').map(name).collect();
        let names: Vec<String> = names.into_iter().filter(|name| !name.is_empty()).collect();
        if !names.is_empty() {
            return Some(names.join("&"));
        }
    }
    let first = |patterns: &[Regex], but: &[&str]| {
        patterns.iter().find_map(|pattern| {
            let name = pattern.captures(&f.title)?.get(1)?.as_str();
            let word = name.to_lowercase();
            let named = !NO_NAME.contains(&&*word) && !but.contains(&&*word);
            named.then(|| name.to_owned())
        })
    };
    first(PARAMS.as_slice(), &[]).or_else(|| {
        let injected = kinds.iter().any(|kind| INJECTED.contains(kind));
        first(FIELDS.as_slice(), &NO_FIELD).filter(|_| injected)
    })
}

/// Whether two findings are about one weakness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Same {
    No,
    /// They can be: only who recorded them can tell.
    Maybe,
    Yes,
}

/// What a finding claims.
#[derive(Clone, Debug)]
pub struct Claim {
    /// `None` when it is not clear.
    place: Option<Place>,
    pub kinds: BTreeSet<&'static str>,
    words: BTreeSet<String>,
    said: BTreeSet<String>,
    pub param: Option<String>,
    /// A machine check is behind it, so the parameter is the one it wrote into.
    checked: bool,
    /// GraphQL has one endpoint for all its operations: without a name it is not clear which
    /// one is meant.
    open: bool,
    /// The operation, where one address takes many of them.
    operation: Option<String>,
    /// The header that opens it to anybody who writes it.
    header: Option<String>,
    /// The files of scripts that its text names.
    scripts: BTreeSet<String>,
}

/// The files of scripts that a finding names: `app.js`.
fn scripts_of(f: &DedupableFinding) -> BTreeSet<String> {
    static SCRIPT: LazyLock<Regex> = LazyLock::new(|| regex(r"[a-z0-9_.-]+\.m?js\b"));
    let text = format!("{} {}", f.title, f.body).to_lowercase();
    let found = SCRIPT.find_iter(&text);
    found.map(|name| name.as_str().to_owned()).collect()
}

/// The header of a request that a finding names, when the site must not believe it.
fn header_of(f: &DedupableFinding) -> Option<String> {
    static HEADER: LazyLock<Regex> = LazyLock::new(|| {
        regex(
            r"\b(x-[a-z0-9-]*[a-z0-9]|forwarded|client-ip|true-client-ip|origin|referer|user-agent)\b",
        )
    });
    let named = |text: &str| {
        let text = text.to_ascii_lowercase();
        let mut all = HEADER
            .find_iter(&text)
            .map(|found| found.as_str().to_owned());
        all.find(|name| !name.contains("csrf") && !name.contains("xsrf"))
    };
    if let Some(sent) = field(f, "header") {
        return Some(sent.to_owned());
    }
    // A title has "origin" as a word.
    field(f, "param")
        .and_then(named)
        .or_else(|| named(&f.title).filter(|name| name.starts_with("x-")))
}

/// Whether the address `path` takes many operations: GraphQL and the RPC of one address.
pub fn takes_many(path: &str) -> bool {
    let last = path.trim_end_matches('/').rsplit('/').next();
    let last = last.unwrap_or_default().to_ascii_lowercase();
    path.contains("graphql") || ["gql", "rpc", "jsonrpc", "json-rpc"].contains(&last.as_str())
}

/// Parameters that pick the screen of a page, so another word is another page.
const SCREENS: [&str; 15] = [
    "action",
    "controller",
    "do",
    "mod",
    "mode",
    "module",
    "option",
    "page",
    "route",
    "screen",
    "section",
    "step",
    "tab",
    "type",
    "view",
];

/// Whether the parameter `name` with `value` can pick a screen. A number is a page of a list.
pub fn is_screen(name: &str, value: &str) -> bool {
    let plain = |c: char| c.is_alphanumeric() || "_-./".contains(c);
    SCREENS.contains(&name.to_ascii_lowercase().as_str())
        && value.chars().any(char::is_alphabetic)
        && value.len() <= 60
        && value.chars().all(plain)
}

/// The screen that `url` picks at a page which has many: `page=profile` of
/// `/index.php?page=profile`.
pub fn screen_of(url: &str) -> Option<String> {
    let url = url::Url::parse(url).ok()?;
    let last = url.path().rsplit('/').next().unwrap_or_default();
    let script = last.rsplit_once('.').is_some_and(|(_, ending)| {
        ["asp", "aspx", "cfm", "cgi", "do", "jsp", "php", "pl"].contains(&ending)
    });
    let mut asked = url.query_pairs();
    let picked = asked.find(|(name, value)| is_screen(name, value));
    let picked = picked.filter(|_| script || url.path() == "/");
    picked.map(|(name, value)| format!("{name}={value}"))
}

/// The operation a finding is about: the one of the request it cites, or the one that its
/// title has behind the address: `POST /graphql AddBed: …`.
fn operation_of(f: &DedupableFinding) -> Option<String> {
    static TITLED: LazyLock<Regex> = LazyLock::new(|| {
        regex(
            r"(/[\w./-]+)\s+\(?(?:(?:mutation|query|method)\s+)?([A-Za-z_][\w.]*)\)?(?:\s+(?:mutation|query))?\s*[:—]",
        )
    });
    if let Some(known) = field(f, "operation") {
        return Some(known.to_owned());
    }
    let named = TITLED.captures(&f.title)?;
    // `addBed` and `drop_key`, and no name of a weakness.
    let name = &named[2];
    let has = |kind: fn(&char) -> bool| name.chars().any(|c| kind(&c));
    let spelled =
        has(char::is_ascii_lowercase) && has(|c| c.is_ascii_uppercase() || "._".contains(*c));
    let word = DedupableFinding {
        title: name.to_owned(),
        category: f.category.clone(),
        ..DedupableFinding::default()
    };
    (takes_many(&named[1]) && spelled && kinds(&word).is_empty()).then(|| name.to_owned())
}

/// Whether the parameter `known` of a machine check is one that a session `wrote`: it names
/// several as `a&b`, and the field `/user/name` of a JSON body as `name` or `user.name`.
pub fn is_one_of(known: &str, wrote: &str) -> bool {
    fn steps(name: &str) -> Vec<&str> {
        name.split(['/', '.', '[', ']'])
            .filter(|step| !step.bytes().all(|byte| byte.is_ascii_digit()))
            .collect()
    }
    wrote.split('&').any(|name| {
        let end = steps(name);
        name == known || (known.starts_with('/') && !end.is_empty() && steps(known).ends_with(&end))
    })
}

impl Claim {
    /// `None` for the inventory of a site: it claims nothing.
    pub fn of(f: &DedupableFinding) -> Option<Self> {
        if f.category == "endpoint" {
            return None;
        }
        let (place, kinds) = (Place::of(f), kinds(f));
        let param = param_of(f, &kinds);
        let whole =
            |kind: &&str| kind.starts_with("graphql") || ["cors", "csrf", "cswsh"].contains(kind);
        let operation = operation_of(f);
        let open = param.is_none() && operation.is_none() && !kinds.iter().all(whole);
        let mut claim = Self {
            open: false,
            place,
            words: vague_words(f, &kinds),
            said: said(&f.title),
            kinds,
            param,
            checked: field(f, "machineCheck").is_some(),
            operation,
            header: header_of(f),
            scripts: scripts_of(f),
        };
        claim.open = open && claim.at_graphql();
        Some(claim)
    }

    fn at_graphql(&self) -> bool {
        let mut spots = self.place.iter().flat_map(|place| &place.spots);
        spots.any(|spot| takes_many(&spot.path))
    }

    /// Whether it says at which endpoint it is and what is wrong there.
    pub fn is_clear(&self) -> bool {
        self.place.is_some() && !self.kinds.is_empty() && !self.open
    }

    /// Whether the other one is about the same weakness. One that names no parameter can be
    /// about each of them.
    pub fn same(&self, other: &Self) -> Same {
        if self.same_header(other) {
            return Same::Yes;
        }
        let kinds = one_repair(&self.kinds, &other.kinds);
        let kinds = match kinds {
            // The same field says what a limit or a second use is about.
            Some(Same::Yes) if self.words != other.words && !self.same_field(other) => Same::Maybe,
            Some(known) => known,
            // The words tell what no name is known for.
            None if self.kinds.is_empty() && other.kinds.is_empty() => {
                // Nobody has a name for it. Only the same title is the same.
                match !self.said.is_empty() && self.said == other.said {
                    true => Same::Yes,
                    false => Same::Maybe,
                }
            }
            None => Same::Maybe,
        };
        let by_script = self.same_script(other);
        let place = match (&self.place, &other.place) {
            (Some(place), Some(theirs)) => match place.meets(theirs) {
                Same::No if by_script != Same::No && place.on_host_of(theirs) => by_script,
                // One session names where the text goes in, the other one where it comes out.
                Same::No if self.kinds.contains("xss_stored") && place.leads_to(theirs) => {
                    Same::Maybe
                }
                // A file and its picture: the check of the same id is missing at both.
                Same::No if self.of_an_owner() && other.of_an_owner() && place.beside(theirs) => {
                    Same::Maybe
                }
                met => met,
            },
            // Nothing says that they have anything in common but their kind.
            _ if kinds == Same::Yes && !self.kinds.is_empty() => Same::Maybe,
            _ => Same::No,
        };
        let open = self.open || other.open;
        let clear = if open { Same::Maybe } else { Same::Yes };
        let place = place.min(self.same_operation(other));
        kinds.min(place).min(self.same_param(other)).min(clear)
    }

    /// Two operations of GraphQL are two places of the site. Two words in the `action` of
    /// another address can go through one check.
    fn same_operation(&self, other: &Self) -> Same {
        // CORS and the like are rules of the address.
        let whole = |claim: &Self| {
            let mut kinds = claim.kinds.iter();
            !claim.kinds.is_empty()
                && kinds.all(|kind| {
                    kind.starts_with("graphql") || ["cors", "csrf", "cswsh"].contains(kind)
                })
        };
        if self.operation == other.operation || whole(self) && whole(other) {
            return Same::Yes;
        }
        let both = self.operation.is_some() && other.operation.is_some();
        match (both, self.at_graphql()) {
            (true, true) => Same::No,
            // One of them does not say which operation it means.
            (false, false) => Same::Yes,
            _ => Same::Maybe,
        }
    }

    /// Whether both name the same operation or screen and the same parameter. Where only one of
    /// them names one, or an address of many operations goes without, nobody knows.
    pub fn same_names(&self, other: &Self) -> bool {
        let open = self.open || other.open;
        !open && self.operation == other.operation && self.one_param(other)
    }

    /// Whether both name the same parameter, each in its own spelling, or both name none.
    fn one_param(&self, other: &Self) -> bool {
        let (Some(a), Some(b)) = (&self.param, &other.param) else {
            return self.param == other.param;
        };
        // The place in the body says more than the name. Two places are the same or not.
        let spells = |known: &str, wrote: &str| {
            let of_body = known.starts_with('/') && !wrote.starts_with('/');
            of_body && is_one_of(known, wrote) || known.ends_with(&format!(".{wrote}"))
        };
        a == b
            || match (self.checked, other.checked) {
                (true, false) => is_one_of(a, b),
                (false, true) => is_one_of(b, a),
                (false, false) => spells(a, b) || spells(b, a),
                _ => false,
            }
    }

    /// Whether both say that the same field has no limit or can be used again.
    fn same_field(&self, other: &Self) -> bool {
        let of_field = |claim: &Self| {
            let mut kinds = claim.kinds.iter();
            kinds.all(|kind| ["rate_limit", "reuse"].contains(kind))
        };
        self.param.is_some() && self.param == other.param && of_field(self) && of_field(other)
    }

    /// Whether one script writes the same parameter into two pages: it is repaired in the script,
    /// whichever page loads it.
    fn same_script(&self, other: &Self) -> Same {
        let xss = |claim: &Self| {
            let mut kinds = claim.kinds.iter();
            !claim.kinds.is_empty() && kinds.all(|kind| ["xss", "xss_dom"].contains(kind))
        };
        let same = self.param.is_some() && self.param == other.param;
        let another = !self.scripts.is_empty()
            && !other.scripts.is_empty()
            && self.scripts.is_disjoint(&other.scripts);
        if !same || another || !xss(self) || !xss(other) {
            return Same::No;
        }
        let dom = |claim: &Self| claim.kinds.contains("xss_dom");
        match (dom(self), dom(other)) {
            // Both name the script, and it is the same one.
            (true, true) if !self.scripts.is_disjoint(&other.scripts) => Same::Yes,
            (false, false) => Same::No,
            _ => Same::Maybe,
        }
    }

    /// Whether the same header opens both to somebody who may not have them, a page and the
    /// call it loads or ten calls that read: the site believes the header at one place.
    fn same_header(&self, other: &Self) -> bool {
        let opens = |claim: &Self| {
            let mut kinds = claim.kinds.iter();
            !claim.kinds.is_empty() && kinds.all(|kind| WHOSE.contains(kind))
        };
        let place = self.place.as_ref().zip(other.place.as_ref());
        self.header.is_some()
            && self.header == other.header
            && place.is_some_and(|(one, other)| one.on_host_of(other))
            && opens(self)
            && opens(other)
    }

    /// Whether it says that nobody checks who asks.
    fn of_an_owner(&self) -> bool {
        !self.kinds.is_empty() && self.kinds.iter().all(|kind| ONE_REPAIR[0].contains(kind))
    }

    /// Whether both name a parameter, and not the same one.
    pub fn at_another_param(&self, other: &Self) -> bool {
        self.same_param(other) == Same::No
    }

    fn same_param(&self, other: &Self) -> Same {
        let (Some(a), Some(b)) = (&self.param, &other.param) else {
            return Same::Yes;
        };
        // One address of GraphQL has many operations, and the field says which one.
        let rule = |claim: &Self| {
            let whole = claim.kinds.iter().all(|kind| OF_THE_CALL.contains(kind));
            whole && !claim.kinds.is_empty() && !claim.at_graphql()
        };
        let who_asks = |claim: &Self| claim.kinds.iter().all(|kind| WHO_ASKS.contains(kind));
        if rule(self) && rule(other) && who_asks(self) && who_asks(other) {
            return Same::Yes;
        }
        // A rule of the call can be got around by either field, or each has its own rule. Or
        // one of them has a name of its own for what is wrong.
        let known = |claim: &Self| rule(claim) || claim.kinds.is_empty();
        let unclear = known(self) && known(other) && (rule(self) || rule(other));
        // Two sessions name what goes in and what comes out, or one of them in Korean.
        let two_ends = |claim: &Self| {
            let place = claim.place.as_ref();
            place.is_some_and(|place| place.spots.len() > 1)
        };
        if self.one_param(other) {
            Same::Yes
        } else if unclear || two_ends(self) || two_ends(other) || a.is_ascii() != b.is_ascii() {
            Same::Maybe
        } else {
            Same::No
        }
    }
}

/// Whether two findings are about two weaknesses, whatever else they share. When all they
/// share is a request (`by_request`) they have to name the same kind at one endpoint.
pub fn differ(a: &DedupableFinding, b: &DedupableFinding, by_request: bool) -> bool {
    let (of_a, of_b) = (kinds(a), kinds(b));
    let kind = one_repair(&of_a, &of_b);
    let kind_differs = kind.is_some_and(|same| same != Same::Yes)
        || kind.is_some() && vague_words(a, &of_a) != vague_words(b, &of_b);
    let Some((at_a, at_b)) = Place::of(a).zip(Place::of(b)) else {
        return kind_differs;
    };
    // Two titles without an endpoint and one request: their addresses are where it shows.
    if by_request && !(at_a.is_named() && at_b.is_named()) {
        return kind_differs;
    }
    let operations = Claim::of(a)
        .zip(Claim::of(b))
        .is_some_and(|(a, b)| a.same_operation(&b) != Same::Yes);
    let of_the_call = |kinds: &BTreeSet<&str>| {
        !kinds.is_empty() && kinds.iter().all(|kind| WHO_ASKS.contains(kind))
    };
    let params = match (param_of(a, &of_a), param_of(b, &of_b)) {
        // The method and the path decide.
        (Some(_), Some(_)) if of_the_call(&of_a) && of_the_call(&of_b) => false,
        (Some(a), Some(b)) => a != b,
        (None, None) => false,
        // The store joins one that names no parameter with the only check that fits. It is
        // still alone, so it is not clear which of several checks it is about.
        (named, _) => {
            let named = if named.is_some() { a } else { b };
            field(named, "machineCheck").is_some() && field(named, "param").is_some()
        }
    };
    !at_a.is(&at_b) || operations || params || kind_differs || (by_request && kind.is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAB: &str = "http://127.0.0.1:8099";

    fn finding(title: &str, tags: &str, url: &str) -> DedupableFinding {
        let mut f = DedupableFinding {
            title: title.to_owned(),
            category: "vuln".to_owned(),
            tags: tags.split_whitespace().map(str::to_owned).collect(),
            ..DedupableFinding::default()
        };
        if !url.is_empty() {
            let url = if url.starts_with('/') {
                format!("{LAB}{url}")
            } else {
                url.to_owned()
            };
            f.extra.insert("url".to_owned(), url.into());
        }
        f
    }

    /// A weakness of the whole call has no parameter, and a header that the site believes is
    /// one weakness wherever it opens a door.
    #[test]
    fn who_asks_is_a_question_of_the_call_and_not_of_a_field() {
        let of = |title: &str, kind: &str, param: &str| {
            let path = title.split(' ').nth(1).unwrap().trim_end_matches(':');
            let mut f = finding(title, "", path);
            for (key, value) in [("kind", kind), ("param", param)] {
                f.extra.insert(key.to_owned(), value.into());
            }
            Claim::of(&f).unwrap()
        };
        let door = of("POST /bell: rings without a login", "broken_auth", "key");
        for (other, same) in [
            (
                ("POST /bell: anybody rings", "access_control", "from"),
                Same::Yes,
            ),
            // It has a name of its own.
            (
                ("POST /bell: the ring of a stranger", "other", "from"),
                Same::Maybe,
            ),
            (("POST /bell: SQL injection", "sqli", "from"), Same::No),
            (
                ("POST /gate: opens without a login", "broken_auth", "key"),
                Same::No,
            ),
        ] {
            let other = of(other.0, other.1, other.2);
            assert_eq!(
                [door.same(&other), other.same(&door)],
                [same; 2],
                "{other:?}"
            );
        }
        let page = of("GET /desk: X-Staff opens it", "access_control", "X-Staff");
        for (other, same) in [
            (
                (
                    "GET /api/desk: a forged header",
                    "broken_auth",
                    "x-staff header",
                ),
                Same::Yes,
            ),
            (
                ("GET /api/desk: a forged header", "broken_auth", "X-Team"),
                Same::No,
            ),
            (
                ("GET /api/desk: a forged header", "broken_auth", "id"),
                Same::No,
            ),
            (
                ("GET /api/desk: XSS in X-Staff", "xss", "X-Staff"),
                Same::No,
            ),
            (
                ("GET /api/keys: keys of others", "data_exposure", "X-Staff"),
                Same::Yes,
            ),
        ] {
            let other = of(other.0, other.1, other.2);
            assert_eq!(
                [page.same(&other), other.same(&page)],
                [same; 2],
                "{other:?}"
            );
        }
    }

    /// The script of two pages is repaired once. A page that the server writes is not.
    #[test]
    fn what_one_script_writes_into_two_pages_is_one_weakness() {
        let of = |title: &str, kind: &str, body: &str| {
            let path = title.split([' ', '?']).nth(1).unwrap();
            let mut f = finding(title, "", path);
            f.body = body.to_owned();
            f.extra.insert("kind".to_owned(), kind.into());
            Claim::of(&f).unwrap()
        };
        let home = of(
            "GET /?from=: DOM XSS",
            "xss_dom",
            "static/greet.js writes it",
        );
        for (title, kind, body, same) in [
            ("GET /start?from=: DOM XSS", "xss_dom", "", Same::Maybe),
            (
                "GET /start?from=: DOM XSS",
                "xss_dom",
                "in greet.js",
                Same::Yes,
            ),
            (
                "GET /start?from=: DOM XSS",
                "xss_dom",
                "in other.js",
                Same::No,
            ),
            ("GET /start?to=: DOM XSS", "xss_dom", "", Same::No),
            ("GET /start?from=: XSS", "xss", "", Same::Maybe),
            ("GET /start?from=: stored", "xss_stored", "", Same::No),
        ] {
            let other = of(title, kind, body);
            assert_eq!(
                [home.same(&other), other.same(&home)],
                [same; 2],
                "{title} {body}"
            );
        }
        let page = |path: &str| of(&format!("GET {path}?q=: reflected XSS"), "xss", "");
        assert_eq!(page("/a").same(&page("/b")), Same::No);
    }

    /// The scan learned that the sections of a feed are items. Before that they are two places.
    #[test]
    fn two_sections_of_one_call_are_one_place_once_the_scan_knows_it() {
        let of = |section: &str| {
            let title = format!("GET /feed-of/{section}: 익명 글의 작성자 노출");
            Claim::of(&finding(
                &title,
                "info-leak",
                &format!("/feed-of/{section}"),
            ))
            .unwrap()
        };
        assert_eq!(of("garden").same(&of("kitchen")), Same::No);
        let mut items = Templates::default();
        items.add("GET", "/feed-of/{id}");
        let seen = ["/feed-of/garden", "/feed-of/kitchen"].map(str::to_owned);
        know_items(items, seen);
        let same = of("garden").same(&of("kitchen"));
        // One that no page called can be something else.
        let export = of("garden").same(&of("export"));
        let request = |path: &str| format!("{LAB}/feed-of/{path}");
        let place =
            Place::of(&finding("GET /feed-of/export: open", "", "/feed-of/export")).unwrap();
        let proof = ["garden", "export"].map(|path| place.has("GET", &request(path)));
        know_items(Templates::default(), []);
        assert_eq!((same, export), (Same::Yes, Same::Maybe));
        assert_eq!(proof, [false, true]);
    }

    #[test]
    fn a_page_that_has_many_screens_says_which_one_is_shown() {
        for (path, screen) in [
            ("/office.php?page=keys&id=4", Some("page=keys")),
            ("/?view=people", Some("view=people")),
            ("/office.php?page=4", None),
            ("/office.php?q=keys", None),
            // A list and its filter.
            ("/rooms?type=small", None),
        ] {
            assert_eq!(
                screen_of(&format!("{LAB}{path}")).as_deref(),
                screen,
                "{path}"
            );
        }
    }

    #[test]
    fn the_operation_of_the_cited_request_is_the_place_of_a_finding() {
        let of = |operation: &str, path: &str| {
            let mut f = finding(&format!("POST {path}: IDOR in `id` parameter"), "", path);
            f.extra.insert("operation".to_owned(), operation.into());
            Claim::of(&f).unwrap()
        };
        for (path, same, other) in [
            ("/graphql", Same::Yes, Same::No),
            ("/office/rpc", Same::Yes, Same::No),
            // One check can stand in front of both.
            ("/office.php", Same::Yes, Same::Maybe),
        ] {
            assert_eq!(of("addBed", path).same(&of("addBed", path)), same, "{path}");
            assert_eq!(
                of("addBed", path).same(&of("dropBed", path)),
                other,
                "{path}"
            );
        }
    }

    #[test]
    fn title_and_tags_name_the_kind() {
        let rows = [
            // English, Korean, and what a machine check writes.
            (
                "GET /search?q=: SQL injection reads the users table",
                "",
                "sqli",
            ),
            (
                "GET /plants?name — SQL 인젝션 (응답 지연으로 확인)",
                "",
                "sqli",
            ),
            (
                "Machine probe fired: sqli (GET /search)",
                "machine-probe sqli",
                "sqli",
            ),
            (
                "POST /sowing: 쿼리 연산자로 조건 우회 (NoSQL Injection)",
                "",
                "nosqli",
            ),
            (
                "POST /sowing: operator injection",
                "no-sql-injection",
                "nosqli",
            ),
            ("GET /tools/date?format — OS 명령 주입 (RCE)", "rce", "cmdi"),
            (
                "POST /render: Jinja2 template injection to RCE",
                "rce",
                "ssti",
            ),
            (
                "POST /soil-report — 토양 분석표의 외부 엔티티 처리 (XXE)",
                "",
                "xxe",
            ),
            ("POST /weather: SSRF 로 온실 센서 응답 조회", "", "ssrf"),
            ("GET /fetch?url: SSRF and local file read", "", "lfi ssrf"),
            ("GET /leaflet sheet 값의 경로 조작", "", "lfi"),
            (
                "POST /upload: arbitrary file write by path traversal",
                "",
                "pathwrite",
            ),
            ("POST /upload: .php 파일 업로드 허용", "", "file_upload"),
            (
                "POST /upload: anybody can upload a page",
                "file-upload broken-auth",
                "broken_auth file_upload",
            ),
            ("POST /upload: stored XSS by file upload", "", "xss_stored"),
            ("POST /plaques: 안내판 문구로 저장형 XSS", "", "xss_stored"),
            ("GET /search?q=: reflected XSS", "xss", "xss"),
            ("GET /search?q=: 반사형 XSS", "", "xss"),
            ("GET /page: DOM XSS from the hash", "xss", "xss_dom"),
            (
                "GET /reset: Host header poisons the reset link",
                "",
                "host_header",
            ),
            (
                "GET /reset — Host/X-Forwarded-Host 헤더가 링크에 반영",
                "",
                "host_header",
            ),
            (
                "GET /cached: X-Forwarded-Host 반영으로 웹 캐시 오염",
                "",
                "cache_poison",
            ),
            (
                "GET /download name 파라미터 CRLF 응답 헤더 인젝션",
                "",
                "crlf",
            ),
            ("GET /go?to=: 오픈 리다이렉트", "", "open_redirect"),
            (
                "GET /oauth/authorize redirect_uri 미검증 (오픈 리다이렉트)",
                "",
                "oauth_redirect",
            ),
            (
                "GET /oauth/authorize?redirect_uri=: open redirect",
                "",
                "oauth_redirect",
            ),
            (
                "GET /oauth/authorize — PKCE 없이 인가 코드 발급",
                "",
                "oauth_pkce",
            ),
            ("POST /profile: 모든 출처를 되돌려 주는 CORS", "", "cors"),
            ("POST /account: CSRF 토큰 없음", "", "csrf"),
            (
                "GET /ws: 교차 사이트 Origin 업그레이드 허용 (CSWSH)",
                "",
                "cswsh",
            ),
            ("GET /ws — WebSocket 핸드셰이크 Origin 미검증", "", "cswsh"),
            ("POST /transfer — 잔액 검사 경쟁 조건(TOCTOU)", "", "race"),
            ("POST /raffle 응모권 한 장을 중복 사용", "", "reuse"),
            (
                "POST /raffle: 응모권 중복 접수 (레이스 컨디션 아님)",
                "",
                "reuse",
            ),
            ("POST /rent: 화분 대여 금액 변조", "", "price"),
            (
                "POST /gate-code: 출입 번호 입력 시도에 제한이 없음",
                "",
                "rate_limit",
            ),
            (
                "POST /raffle: 응모 횟수 제한 없이 응모권 중복 제출",
                "",
                "reuse",
            ),
            ("POST /photos: no size limit", "", "size_limit"),
            ("POST /photos: 사진 용량 제한 없음", "", "size_limit"),
            (
                "POST /members: 회원 번호마다 답이 달라 계정 열거",
                "user-enumeration",
                "enumeration",
            ),
            (
                "GET /shed: 기본 관리자 비밀번호로 열림",
                "",
                "default_login",
            ),
            (
                "POST /gate-code: no rate limiting, brute force works",
                "",
                "rate_limit",
            ),
            (
                "POST /logout 뒤에 출입증 세션이 그대로 유효",
                "session",
                "session_end",
            ),
            (
                "POST /logout: session works after logout",
                "",
                "session_end",
            ),
            (
                "GET /ws — 세션 쿠키가 평문 ws:// 로 전송됨",
                "websocket",
                "cleartext",
            ),
            (
                "POST /graphql: introspection is on",
                "graphql",
                "graphql_introspection",
            ),
            (
                "POST /graphql — 별칭(alias) 배치 10개 실행",
                "graphql",
                "graphql_batching",
            ),
            (
                "GET /hives/:id: 이웃 양봉가의 벌통 기록 (IDOR)",
                "bfla",
                "idor",
            ),
            (
                "GET /watering: 방문객이 급수 일정을 바꿈",
                "broken-access-control",
                "access_control",
            ),
            (
                "GET /profile: served without a session",
                "broken_auth",
                "broken_auth",
            ),
            (
                "GET /soil-report: 오류 화면에 스택 표시",
                "",
                "verbose_error",
            ),
            // A word that has another meaning here.
            ("GET /: 식물원이 쓰는 기술 스택 소개", "", ""),
            ("POST /profile: 토큰 유효성 검사 순서", "", ""),
            // The path names nothing, and a cause goes before an effect.
            ("GET /ssrf-test/xss: slow answer", "", ""),
            (
                "GET /search: SQL injection without a session",
                "broken-auth",
                "sqli",
            ),
            // Nothing that is known.
            ("GET /: 보안 헤더 없음", "headers", ""),
            (
                "Machine probe fired: graphql (POST /graphql)",
                "machine-probe graphql",
                "",
            ),
        ];
        for (title, tags, expected) in rows {
            let named = kinds(&finding(title, tags, ""));
            let expected: BTreeSet<&str> = expected.split_whitespace().collect();
            assert_eq!(named, expected, "{title}");
        }
        let inventory = DedupableFinding {
            category: "endpoint".to_owned(),
            ..finding("GET /search?q=: reflected XSS", "xss", "")
        };
        assert!(kinds(&inventory).is_empty());
    }

    /// What each pair of records is: one weakness, or two as far as anybody can see.
    #[test]
    fn two_records_are_one_weakness_only_when_endpoint_and_kind_are_the_same() {
        const PLANT: &str = "/plants/FERN-7";
        // Keys as they stand in an address, three of one kind.
        const BEDS: [&str; 3] = [
            "/api/bed/Tq7LmZ0xVb3KdR9w/soil?near=a",
            "/api/bed/x4_NcP-8sHfW2jYv/soil?near=%27",
            "/api/bed/-mE6gU1tQzB5oXrK/soil",
        ];
        let same = [
            (
                (
                    "GET /reset: Host header injection poisons the reset link",
                    "",
                    "/reset",
                ),
                (
                    "GET /reset — X-Forwarded-Host 헤더가 재설정 링크에 반영",
                    "",
                    "/reset?x=1",
                ),
            ),
            (
                ("GET /search?q=: reflected XSS", "", "/search"),
                ("GET /search에서 `q` 파라미터 반사형 XSS", "", "/search?q=1"),
            ),
            // Ids, open values and a slash too many.
            (
                (
                    "PATCH /hives/{id}: 이웃 벌통의 이름 변경 (IDOR)",
                    "",
                    "/hives/12",
                ),
                ("PATCH /hives/:hiveId: BOLA", "", "/hives/7"),
            ),
            (
                ("GET //club/seeds/12/: IDOR", "", "/club/seeds/12"),
                ("[GET /club/seeds/*] IDOR", "", "/club/seeds/9"),
            ),
            // The address says what the open value was.
            (
                ("GET /plants/{code}: SQL injection", "", PLANT),
                ("GET /plants/FERN-7: SQLi", "", PLANT),
            ),
            (
                ("GET /plants/{code}: SQL injection", "", "/plants/장미"),
                ("GET /plants/장미: SQLi", "", "/plants/장미"),
            ),
            // The address is the page that shows it, and the socket has the host of the page.
            (
                ("GET /ws: cross-site WebSocket hijacking", "", "/chat"),
                ("GET /ws: CSWSH", "", "ws://localhost:8099/ws"),
            ),
            (
                ("GET http://localhost:8099/search: SQLi", "", ""),
                ("GET /search: SQL 인젝션", "", "/search"),
            ),
            (
                ("GET /Trees(1)/Name: SQLi", "", "/"),
                ("(GET /Trees(1)/Name) SQL injection", "", "/"),
            ),
            (
                ("Machine probe fired: sqli (GET /search)", "", "/search"),
                ("`GET /search`에서 SQL 인젝션", "", "/search"),
            ),
            (
                ("GET /list?page=1&sort=x: SQLi", "", "/list"),
                ("GET /list?sort=&page=: SQLi", "", "/list"),
            ),
            (
                ("POST /graphql: CSRF", "", "/graphql"),
                ("POST /graphql: no CSRF token", "", "/graphql"),
            ),
            (
                ("POST /graphql addBed: IDOR", "", "/graphql"),
                ("POST /graphql (mutation addBed): IDOR", "", "/graphql"),
            ),
            (
                ("POST /graphql addBed: CSRF", "", "/graphql"),
                ("POST /graphql dropBed: CSRF", "", "/graphql"),
            ),
            (
                ("POST /graphql `hive` field: IDOR", "", "/graphql"),
                ("POST /graphql hive 필드 IDOR", "", "/graphql"),
            ),
            // The kind leaves open what it is about, and both titles say the same.
            (
                ("POST /gate-code: 입력 시도 제한 없음", "", "/gate-code"),
                ("POST /gate-code — 입력 시도: 제한 없음", "", "/gate-code"),
            ),
            // What a logout has to end is clear.
            (
                ("POST /logout: visitor session still valid", "", "/logout"),
                ("POST /logout 뒤에도 세션이 유효", "", "/logout"),
            ),
            // One that names no parameter can be about the one that is named.
            (
                ("POST /search: SQL injection", "", "/search"),
                ("POST /search `q` param: SQL injection", "", "/search"),
            ),
            // The key of one bed is no endpoint of its own.
            (
                ("GET /api/bed/{key}/soil?near=: SQLi", "sqli", BEDS[0]),
                (
                    "Machine probe fired: sqli in near (GET /api/bed/x4_NcP-8sHfW2jYv/soil)",
                    "sqli",
                    BEDS[1],
                ),
            ),
            (
                (
                    "Machine probe fired: sqli (GET /api/bed/Tq7LmZ0xVb3KdR9w/soil)",
                    "sqli",
                    BEDS[0],
                ),
                (
                    "SQL injection: GET /api/bed/-mE6gU1tQzB5oXrK/soil",
                    "sqli",
                    BEDS[2],
                ),
            ),
            // Its address says the endpoint when the title does not.
            (
                ("soil 검색 near 파라미터 SQL 인젝션", "sqli", BEDS[1]),
                ("GET /api/bed/{key}/soil?near=: SQLi", "sqli", BEDS[0]),
            ),
            (
                ("leaflet.cgi 값의 경로 조작", "", "/leaflet.cgi"),
                ("GET /leaflet.cgi: 경로 조작", "", "/leaflet.cgi"),
            ),
            // The text goes in at the first one and comes out at the second one.
            (
                (
                    "PUT /badge → GET /visitors: 2차 SQL 인젝션",
                    "sqli",
                    "/visitors",
                ),
                (
                    "GET /visitors 저장형 SQL 인젝션 (PUT /badge name)",
                    "sqli",
                    "/visitors",
                ),
            ),
            (
                (
                    "PUT /badge → GET /visitors/{id}: 저장형 XSS",
                    "xss",
                    "/badge",
                ),
                (
                    "PUT /badge → /visitors/{id} stored XSS",
                    "xss",
                    "/visitors/3",
                ),
            ),
            (
                (
                    "PUT /badge → GET /visitors/{id}: 저장형 XSS",
                    "xss",
                    "/badge",
                ),
                ("GET /visitors/{id}: 저장형 XSS", "", "/visitors/3"),
            ),
            // Several words for one thing that nobody checks.
            (
                (
                    "GET /desk/3/calls: 탈퇴 후에도 열림 (권한 미회수)",
                    "access-revocation",
                    "/desk/3/calls",
                ),
                ("GET /desk/3/calls 소속 확인 누락", "bfla", "/desk/3/calls"),
            ),
            (
                ("GET /hives/{id} IDOR", "idor", "/hives/7"),
                (
                    "GET /hives/{id}: 권한 검사 누락",
                    "broken-access-control",
                    "/hives/9",
                ),
            ),
            (
                (
                    "PUT /order/{id}: plan 대량 할당",
                    "mass-assignment",
                    "/order/4",
                ),
                (
                    "PUT /order/{id}: 클라이언트가 보낸 값으로 금액 조작",
                    "",
                    "/order/5",
                ),
            ),
            (
                ("GET /gate: 이상한 동작", "", "/gate"),
                ("GET /gate: 이상한 동작", "", "/gate"),
            ),
        ];
        // They can be one, and only who reads them can say it: both stay until then.
        let asked = [
            (
                (
                    "GET /leaflet: DB 자격증명 노출",
                    "info-leak,credentials",
                    "/leaflet",
                ),
                (
                    "GET /leaflet: 오류 응답에 스택 추적",
                    "verbose-error",
                    "/leaflet",
                ),
            ),
            (
                ("POST /gate-code: 입력 시도 제한 없음", "", "/gate-code"),
                (
                    "POST /gate-code: 네 자리 번호 무차별 대입",
                    "",
                    "/gate-code",
                ),
            ),
            (
                ("POST /raffle: 응모권 한 장을 중복 사용", "", "/raffle"),
                ("POST /raffle?slip=: ticket reuse", "", "/raffle"),
            ),
            (
                ("PUT /me `role` 필드 mass assignment", "", "/me"),
                ("PUT /me `is_guide` 필드 대량 할당", "", "/me"),
            ),
            (
                (
                    "POST /pickup: 서명 없이 화분 수령",
                    "unsigned-pickup",
                    "/pickup",
                ),
                (
                    "POST /pickup: 확인서가 빠져도 나감",
                    "logic unsigned-pickup",
                    "/pickup",
                ),
            ),
            (
                (
                    "PATCH /basket 화분 수량을 줄여도 할인이 유지됨",
                    "business-logic",
                    "/basket",
                ),
                (
                    "PATCH /basket: 수량을 줄인 뒤 할인이 그대로 유지",
                    "logic",
                    "/basket",
                ),
            ),
            (
                ("POST /gate-code: 입력 시도 제한 없음", "", "/gate-code"),
                (
                    "POST /gate-code: 문자 발송 요청 제한 없음",
                    "",
                    "/gate-code",
                ),
            ),
            (
                ("POST /gate-code: visitor slip reuse after use", "", ""),
                ("POST /gate-code: old gate code reuse allowed", "", ""),
            ),
            (
                ("POST /desk: the coupon stays after refund", "desk", "/desk"),
                ("POST /desk: the fee is skipped", "desk", "/desk"),
            ),
            (
                ("POST /desk: can order a sold out plant", "", "/desk"),
                (
                    "POST /desk: can order a plant for another user",
                    "",
                    "/desk",
                ),
            ),
            (
                ("POST /desk: negative amount in count", "", "/desk"),
                ("POST /desk: price tampering in total", "", "/desk"),
            ),
        ];
        for (a, b) in &asked {
            let [a, b] = [a, b].map(|(title, tags, url)| {
                Claim::of(&finding(title, &tags.replace(',', " "), url)).unwrap()
            });
            assert_eq!([a.same(&b), b.same(&a)], [Same::Maybe; 2], "{a:#?} {b:#?}");
        }
        let two = [
            // Another kind at the same endpoint.
            (
                ("GET /reset: Host header injection", "", "/reset"),
                (
                    "GET /reset: cache poisoning by X-Forwarded-Host",
                    "",
                    "/reset",
                ),
            ),
            (
                ("POST /plaques: stored XSS", "", "/plaques"),
                ("POST /plaques: XSS", "", "/plaques"),
            ),
            (
                ("POST /graphql: 인트로스펙션 노출", "", "/graphql"),
                ("POST /graphql: 별칭 배치 허용", "", "/graphql"),
            ),
            // The kind leaves open what it is about.
            (
                ("POST /gate: pass code sent in cleartext", "", "/gate"),
                ("POST /gate: pass code kept in cleartext", "", "/gate"),
            ),
            (
                ("POST /gate: 출입 암호가 평문으로 전송됨", "", "/gate"),
                ("POST /gate: 응답 본문에 출입 암호 평문 노출", "", "/gate"),
            ),
            (
                ("POST /plaques: no length limit on the story", "", ""),
                ("POST /plaques: no size limit on the photo", "", ""),
            ),
            // Both are at one endpoint and one of them has no name.
            (
                ("PATCH /basket: 할인이 그대로 유지", "", "/basket"),
                ("PATCH /basket: 품절된 화분을 담음", "", "/basket"),
            ),
            (
                ("PATCH /basket: 할인이 그대로 유지", "", "/basket"),
                ("PATCH /basket: IDOR", "", "/basket"),
            ),
            // The same text comes out at two places.
            (
                ("PUT /badge → GET /visitors: 저장형 XSS", "", "/badge"),
                ("PUT /badge → GET /guide: 저장형 XSS", "", "/badge"),
            ),
            // What goes in and what comes out, or two fields that go in.
            (
                (
                    "PUT /badge → GET /visitors: 이름 필드 저장형 XSS",
                    "",
                    "/badge",
                ),
                (
                    "PUT /badge → GET /visitors: 저장형 XSS (label 필드)",
                    "",
                    "/badge",
                ),
            ),
            (
                ("GET /fetch?url=: SSRF", "", "/fetch"),
                ("GET /fetch?url=: SSRF and local file read", "", "/fetch"),
            ),
            (
                ("POST /gate-code: slip token still valid after use", "", ""),
                (
                    "POST /gate-code: session still valid with a new code",
                    "",
                    "",
                ),
            ),
            // Another method, path, parameter or host.
            (
                ("GET /search: SQLi", "", "/search"),
                ("POST /search: SQLi", "", "/search"),
            ),
            (
                ("GET /꽃/검색: SQLi", "", "/"),
                ("GET /나무/검색: SQLi", "", "/"),
            ),
            (
                ("GET /search?q=: XSS", "", "/search"),
                ("GET /search?lang=: XSS", "", "/search"),
            ),
            (
                ("GET /search: SQLi", "", "https://www.garden.test/search"),
                ("GET /search: SQLi", "", "https://api.garden.test/search"),
            ),
            (
                ("GET /Trees(1): SQLi", "", "/"),
                ("GET /Trees(2): SQLi", "", "/"),
            ),
            (
                ("GET /list?page=1&sort=x: SQLi", "", "/list"),
                ("GET /list?sort=x: SQLi", "", "/list"),
            ),
            (
                ("POST /plaques: stored XSS in title", "", "/plaques"),
                (
                    "POST /plaques: stored XSS in the content field",
                    "",
                    "/plaques",
                ),
            ),
            (
                ("POST /plaques: 제목에 저장형 XSS", "", "/plaques"),
                ("POST /plaques: 본문에 저장형 XSS", "", "/plaques"),
            ),
            // Which operation of the endpoint?
            (
                ("POST /graphql: hives of others (IDOR)", "", "/graphql"),
                ("POST /graphql: seeds of others (IDOR)", "", "/graphql"),
            ),
            (
                ("POST /graphql?id=: IDOR (addBed)", "", "/graphql"),
                ("POST /graphql dropBed: IDOR", "", "/graphql"),
            ),
            (
                ("POST /graphql addBed: IDOR", "", "/graphql"),
                ("POST /graphql mutation dropBed — IDOR", "", "/graphql"),
            ),
            // Two endpoints that are each weak: not clear.
            (
                ("GET /a, POST /b: CSRF", "", "/a"),
                ("GET /a: CSRF", "", "/a"),
            ),
            (
                ("GET /search, /plants: XSS", "", "/search"),
                ("GET /search: XSS", "", "/search"),
            ),
            (
                ("GET /search와 /plants: XSS", "", "/search"),
                ("GET /search: XSS", "", "/search"),
            ),
            (
                ("GET/POST /gate: CSRF", "", "/gate"),
                ("POST /gate: CSRF", "", "/gate"),
            ),
        ];
        for (pairs, expected) in [(&same[..], true), (&two[..], false)] {
            for (a, b) in pairs {
                let [a, b] = [a, b].map(|(title, tags, url)| {
                    let f = finding(title, &tags.replace(',', " "), url);
                    Claim::of(&f).unwrap()
                });
                let same = [a.same(&b), b.same(&a)];
                assert_eq!(same[0], same[1], "{a:#?} {b:#?}");
                assert_eq!(same[0] == Same::Yes, expected, "{same:?} {a:#?} {b:#?}");
            }
        }
    }

    #[test]
    fn a_word_of_a_session_means_a_check() {
        for (word, check, expected) in [
            ("sqli", "sqli", true),
            ("SQL injection", "sqli", true),
            ("broken_access_control", "idor", true),
            ("csrf", "csrf", true),
            ("csrf", "sqli", false),
            ("strange", "csrf", false),
            ("csrf", "jwt", false),
        ] {
            assert_eq!(means(word, check), expected, "{word} {check}");
        }
    }

    /// A name from the list counts more than the words of a title.
    #[test]
    fn the_kind_that_was_picked_is_the_kind() {
        let picked = |title: &str, kind: &str| {
            let mut f = finding(title, "", "/basket");
            f.extra.insert("kind".to_owned(), kind.into());
            f
        };
        assert_eq!(
            kinds(&picked("PATCH /basket: SQLi", "amount")),
            ["amount"].into()
        );
        assert_eq!(
            kinds(&picked("PATCH /basket: SQLi", "other")),
            ["sqli"].into()
        );
        assert!(kinds(&picked("PATCH /basket: odd", "no such kind")).is_empty());
        let one = Claim::of(&picked("PATCH /basket: 합계가 이상함", "amount")).unwrap();
        let other = Claim::of(&picked("PATCH /basket: qty below zero", "amount")).unwrap();
        assert_eq!(one.same(&other), Same::Yes);
        assert_eq!(names().last(), Some(&"other"));
    }

    /// Who recorded the second one is asked only when it can be about the same weakness.
    #[test]
    fn what_can_be_one_weakness_is_told_from_what_cannot() {
        for (a, b, expected) in [
            ("GET /a: strange answer", "GET /a: SQLi", Same::Maybe),
            ("GET /a: one thing", "GET /a: another matter", Same::Maybe),
            (
                "GET /a: slip in cleartext",
                "GET /a: code in cleartext",
                Same::Maybe,
            ),
            ("GET /a: XSS", "PUT /b → GET /a: stored XSS", Same::Maybe),
            (
                "PUT /b → GET /a: stored XSS",
                "PUT /b → GET /c: stored XSS",
                Same::Maybe,
            ),
            (
                "POST /graphql: IDOR",
                "POST /graphql: orders of others (IDOR)",
                Same::Maybe,
            ),
            ("GET /a: SQLi", "GET /a: XSS", Same::No),
            ("GET /a: SQLi", "GET /b: SQLi", Same::No),
            ("GET /a?q=: SQLi", "GET /a?id=: SQLi", Same::No),
            ("GET /a: strange answer", "GET /b: strange answer", Same::No),
            // Where it goes in and where it comes out.
            (
                "POST /reviews: stored XSS",
                "GET /plants/{id}: stored XSS",
                Same::Maybe,
            ),
            (
                "POST /reviews: stored XSS",
                "POST /badge: stored XSS",
                Same::No,
            ),
            (
                "DELETE /shares/{id}: /s/{token} still opens (access revocation)",
                "GET /s/{token}: stale access after the share ended",
                Same::Maybe,
            ),
            // The item and a part of it.
            (
                "GET /files/{id}: IDOR",
                "GET /files/{id}/thumb: owner check missing (IDOR)",
                Same::Maybe,
            ),
            (
                "GET /files/{id}: IDOR",
                "PUT /files/{id}/name: IDOR",
                Same::No,
            ),
            (
                "GET /files/{id}: SQLi",
                "GET /files/{id}/thumb: SQLi",
                Same::No,
            ),
            ("GET /files: IDOR", "GET /files/{id}: IDOR", Same::No),
            // How a rule is got around has several names.
            (
                "PUT /me: mass assignment of role",
                "PUT /me: broken access control",
                Same::Maybe,
            ),
            (
                "POST /coupon: 쿠폰 중복 사용",
                "POST /coupon: race condition",
                Same::Maybe,
            ),
            (
                "POST /coupon: 쿠폰 중복 사용",
                "POST /coupon: SQLi",
                Same::No,
            ),
            // No endpoint: only the kind can say it.
            ("Search has a SQLi", "GET /a: SQLi", Same::Maybe),
            ("Search has a strange answer", "GET /a: SQLi", Same::No),
        ] {
            let [one, other] = [a, b].map(|title| Claim::of(&finding(title, "", "")).unwrap());
            assert_eq!(one.same(&other), expected, "{a} / {b}");
        }
    }

    #[test]
    fn a_title_names_its_parameter() {
        for (title, expected) in [
            ("GET /go?to=: open redirect", Some("to")),
            ("GET /plants?name — SQL 인젝션", Some("name")),
            ("GET /search?q=<script>: XSS", Some("q")),
            ("GET /list?page=1&sort=x: SQLi", Some("page&sort")),
            ("POST /plaques: stored XSS in title", Some("title")),
            (
                "POST /plaques: stored XSS via `donor` (curator page)",
                Some("donor"),
            ),
            ("POST /plaques: 제목에 저장형 XSS", Some("제목")),
            // It is no place that a session wrote into.
            ("GET /search: XSS in the response", None),
            ("GET /hives/7: IDOR in labels", None),
            ("POST /render `text` parameter: SSTI", Some("text")),
            ("POST /render — text 파라미터 비인증 SSTI", Some("text")),
            ("XSS (param: msg)", Some("msg")),
            ("GET /download name 파라미터 CRLF", Some("name")),
            ("GET /search: XSS in the query parameter lang", Some("lang")),
            ("POST /render: the parameter is reflected", None),
            ("POST /render: 검색 파라미터 반사", None),
            ("POST /render: SSTI", None),
        ] {
            let f = finding(title, "", "");
            assert_eq!(param_of(&f, &kinds(&f)).as_deref(), expected, "{title}");
        }
    }

    /// What the report may make one of, by the address they share and by the request.
    #[test]
    fn findings_that_share_a_request_are_one_only_when_they_name_the_same_kind() {
        for (a, b, by_address, by_request) in [
            ("GET /a: SQLi", "GET /a: SQL injection", false, false),
            ("GET /a: SQLi", "GET /a: XSS", true, true),
            ("GET /a: SQLi", "GET /b: SQLi", true, true),
            ("GET /a?q=: SQLi", "GET /a?id=: SQLi", true, true),
            (
                "GET /a: slip in cleartext",
                "GET /a: code in cleartext",
                true,
                true,
            ),
            (
                "GET /a: slip in cleartext",
                "GET /a — slip in cleartext",
                false,
                false,
            ),
            // A kind that is not known.
            ("GET /a: strange answer", "GET /a: SQLi", false, true),
            ("GET /a: strange answer", "GET /a: another one", false, true),
            // An endpoint that is not known.
            ("Strange answer", "GET /a: SQLi", false, false),
            ("Search has a SQLi", "GET /a: XSS", true, true),
        ] {
            let [a, b] = [a, b].map(|title| finding(title, "", ""));
            let differs = (differ(&a, &b, false), differ(&a, &b, true));
            assert_eq!(
                differs,
                (by_address, by_request),
                "{} / {}",
                a.title,
                b.title
            );
        }
    }
}
