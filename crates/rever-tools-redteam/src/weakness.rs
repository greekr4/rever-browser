//! When two findings are about one weakness: the same endpoint and the same kind.
//!
//! Both are read from what a session writes (`METHOD /path` and the kind in the title, the
//! tags) or from the endpoint of a machine check. What is not clear makes them two: a
//! finding that is lost is worse than one that is there twice.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use rever_analysis::endpoint_template::template_path;
use rever_scope::findings_dedupe::{DedupableFinding, title_without_param};
use rever_scope::findings_scope::origin_of;
use serde_json::Value;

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
/// local files" is not the finding "SSRF". They are looked for in the [`plain`] text.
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
            r"price.?(?:tamper|manip)|(?:가격|단가|금액) ?(?:변조|조작)",
        ),
        (
            "rate_limit",
            r"rate.?limit|brute.?force|무차별 ?대입|(?:시도|로그인 ?횟수|속도|요청 ?수).{0,8}제한|요청 ?제한",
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
            r"\bbfla\b|broken.?(?:access|function)|access.?control",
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

/// The kinds of weakness a finding names. Empty when it names none of the known ones.
pub fn kinds(f: &DedupableFinding) -> BTreeSet<&'static str> {
    if f.category == "endpoint" {
        return BTreeSet::new();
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

/// Kinds that leave open what they are about: no limit on the text or on the picture, a
/// password that is sent or that is kept in cleartext.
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

fn field<'a>(f: &'a DedupableFinding, key: &str) -> Option<&'a str> {
    f.extra.get(key).and_then(Value::as_str)
}

static METHOD: LazyLock<Regex> =
    LazyLock::new(|| regex(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"));

/// `METHOD /path` or `METHOD https://host/path`, without the query.
static ENDPOINT: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r#"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) +((?:https?|wss?)://[^/\s]+)?(/[^\s?#`"]*)"#,
    )
});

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

/// The path with its ids and open values as `:id`, and without empty segments.
fn folded(path: &str) -> String {
    let path = OPEN.replace_all(path, |found: &regex::Captures| {
        if found[0].starts_with('/') {
            "/:id"
        } else {
            ":id"
        }
    });
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    template_path(&escaped(format!("/{}", segments.join("/"))))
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

/// The method, the path and the host in a title, when it names one endpoint.
fn titled(title: &str) -> Option<(String, String, Option<String>)> {
    let mut found = ENDPOINT.captures_iter(title).map(|hit| {
        let path = PARTICLE.replace(bare(&hit[3]), "${1}");
        let host = hit.get(2).map(|host| host.as_str().to_owned());
        (hit[1].to_owned(), folded(bare(&path)), host)
    });
    let (method, path, host) = found.next()?;
    let another = found.any(|(m, p, _)| (&m, &p) != (&method, &path))
        || METHOD.find_iter(title).any(|m| m.as_str() != method)
        || SEVERAL.is_match(title);
    (!another).then_some((method, path, host))
}

/// The endpoint a finding is about.
#[derive(Debug, PartialEq)]
pub struct Place {
    /// The host in its title or its address. `None` when it has neither.
    host: Option<String>,
    /// The site it was recorded on: the domain, without the name of a host in it.
    site: Option<String>,
    method: String,
    path: String,
    /// The path of its address, when the title leaves a value of it open: `/plants/{code}`
    /// with the address `/plants/FERN-7` is the finding about `/plants/FERN-7`.
    example: Option<String>,
}

impl Place {
    /// `None` when the finding names no method and path, or more than one.
    pub fn of(f: &DedupableFinding) -> Option<Self> {
        let checked = field(f, "machineEndpoint").and_then(|endpoint| endpoint.split_once(' '));
        let (method, path, host) = match checked {
            Some((method, path)) => (method.to_owned(), folded(path), None),
            None => titled(&f.title)?,
        };
        let url = field(f, "url").and_then(|url| url::Url::parse(url).ok());
        let example = url.as_ref().map(|url| folded(url.path())).filter(|real| {
            let (open, real) = (path.split('/'), real.split('/'));
            open.clone().count() == real.clone().count()
                && open.zip(real).all(|(o, r)| o == ":id" || o == r)
        });
        let named = host.and_then(|host| url::Url::parse(&host).ok()).or(url);
        let site = named.as_ref().and_then(|url| origin_of(Some(url.as_str())));
        Some(Self {
            host: named.as_ref().and_then(host_of),
            site: site.or_else(|| field(f, "origin").map(str::to_owned)),
            method,
            example: example.filter(|real| *real != path),
            path,
        })
    }

    /// The endpoint of a call.
    pub fn of_call(method: &str, url: &str) -> Option<Self> {
        let url = url::Url::parse(url).ok()?;
        Some(Self {
            host: host_of(&url),
            site: origin_of(Some(url.as_str())),
            method: method.to_ascii_uppercase(),
            path: folded(url.path()),
            example: None,
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn is(&self, other: &Self) -> bool {
        let paths = |place: &Self| [Some(place.path.clone()), place.example.clone()];
        let theirs = paths(other);
        let one_host = match (&self.host, &other.host) {
            (Some(host), Some(theirs)) => host == theirs,
            // One of them says no more than the site.
            _ => self.site == other.site,
        };
        one_host
            && self.method == other.method
            && paths(self)
                .iter()
                .any(|path| path.is_some() && theirs.contains(path))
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

/// What a finding claims, when its endpoint and its kind are clear.
#[derive(Debug)]
pub struct Claim {
    place: Place,
    pub kinds: BTreeSet<&'static str>,
    words: BTreeSet<String>,
    pub param: Option<String>,
    /// A machine check is behind it, so the parameter is the one it wrote into.
    checked: bool,
}

/// Whether the parameter `known` of a machine check is one that a session `wrote`: it names
/// several as `a&b`, and the field `/user/name` of a JSON body as `name` or `user.name`.
fn is_one_of(known: &str, wrote: &str) -> bool {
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
    pub fn of(f: &DedupableFinding) -> Option<Self> {
        let (place, kinds) = (Place::of(f)?, kinds(f));
        let param = param_of(f, &kinds);
        // GraphQL has one endpoint for all its operations: without a name it is not clear
        // which one is meant.
        let whole =
            |kind: &&str| kind.starts_with("graphql") || ["cors", "csrf", "cswsh"].contains(kind);
        let clear = param.is_some() || !place.path.contains("graphql") || kinds.iter().all(whole);
        (clear && !kinds.is_empty()).then(|| Self {
            place,
            words: vague_words(f, &kinds),
            kinds,
            param,
            checked: field(f, "machineCheck").is_some(),
        })
    }

    /// Whether the other one can be about the same weakness. One that names no parameter
    /// can be about each of them.
    pub fn fits(&self, other: &Self) -> bool {
        let param = match (&self.param, &other.param) {
            (Some(a), Some(b)) if a != b => match (self.checked, other.checked) {
                (true, false) => is_one_of(a, b),
                (false, true) => is_one_of(b, a),
                _ => false,
            },
            _ => true,
        };
        param
            && self.kinds == other.kinds
            && self.words == other.words
            && self.place.is(&other.place)
    }
}

/// Whether two findings are about two weaknesses, whatever else they share. When all they
/// share is a request (`by_request`) they have to name the same kind at one endpoint.
pub fn differ(a: &DedupableFinding, b: &DedupableFinding, by_request: bool) -> bool {
    let (of_a, of_b) = (kinds(a), kinds(b));
    let known = !of_a.is_empty() && !of_b.is_empty();
    let kind_differs = known && (of_a != of_b || vague_words(a, &of_a) != vague_words(b, &of_b));
    let Some((at_a, at_b)) = Place::of(a).zip(Place::of(b)) else {
        return kind_differs;
    };
    let params = match (param_of(a, &of_a), param_of(b, &of_b)) {
        (Some(a), Some(b)) => a != b,
        (None, None) => false,
        // The store joins one that names no parameter with the only check that fits. It is
        // still alone, so it is not clear which of several checks it is about.
        (named, _) => {
            let named = if named.is_some() { a } else { b };
            field(named, "machineCheck").is_some() && field(named, "param").is_some()
        }
    };
    !at_a.is(&at_b) || params || kind_differs || (by_request && !known)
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

    /// The same weakness or two: what each pair of records is.
    #[test]
    fn two_records_are_one_weakness_only_when_endpoint_and_kind_are_the_same() {
        const PLANT: &str = "/plants/FERN-7";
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
        ];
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
            (
                ("POST /gate-code: visitor slip reuse after use", "", ""),
                ("POST /gate-code: old gate code reuse allowed", "", ""),
            ),
            (
                ("POST /gate-code: 입력 시도 제한 없음", "", ""),
                ("POST /gate-code: 문자 발송 요청 제한 없음", "", ""),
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
            // No method, two endpoints, or a kind nobody knows: not clear.
            (
                ("leaflet.cgi 값의 경로 조작", "", "/leaflet.cgi"),
                ("GET /leaflet.cgi: 경로 조작", "", "/leaflet.cgi"),
            ),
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
            (
                ("GET /gate: 이상한 동작", "", "/gate"),
                ("GET /gate: 이상한 동작", "", "/gate"),
            ),
        ];
        for (pairs, expected) in [(&same[..], true), (&two[..], false)] {
            for (a, b) in pairs {
                let claims = [a, b].map(|(title, tags, url)| Claim::of(&finding(title, tags, url)));
                let [a_claim, b_claim] = &claims;
                let fits = a_claim.as_ref().zip(b_claim.as_ref());
                assert_eq!(
                    fits.is_some_and(|(a, b)| a.fits(b)),
                    expected,
                    "{claims:#?}"
                );
            }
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
            ("GET /a: slip reuse", "GET /a: code reuse", true, true),
            ("GET /a: slip reuse", "GET /a — slip reuse", false, false),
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
