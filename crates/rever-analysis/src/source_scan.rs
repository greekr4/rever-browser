//! The static pass of an API scan: what a page's scripts name without running them.
//! Endpoint calls with their method, URL constants, WebSocket URLs and query
//! parameters that only a comment mentions. Deterministic: plain patterns and a token
//! walk over the captured script bodies, no model.
//!
//! A call is read at `fetch`, at `.get(` and the other verbs, and at every function of
//! the page that hands its first parameter on to `fetch`: `api('/users')` is a call when
//! the page has `const api = (path) => fetch(BASE + path)`. No list of names is kept.
//!
//! shortcut: tokens, not a syntax tree. A helper that is a method, a class or a curried
//! function, and a URL whose start the page computes, are left out. Use a real parser
//! (oxc, swc) if bundles need more.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

use regex::{Captures, Regex};

/// One endpoint a script calls or describes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceEndpoint {
    /// Upper case, e.g. `POST`. [`UNKNOWN_METHOD`] when the script does not say it.
    pub method: String,
    /// As the script names it, with a known constant prefix resolved, e.g.
    /// `/api/login` or `http://127.0.0.1:8120/api/v1/settings`. A part of the path the
    /// script computes reads [`ID`], e.g. `/api/users/{id}`.
    pub url: String,
    /// The URL of the script that names it.
    pub script: String,
    /// 1-based line in that script.
    pub line: usize,
    /// Every mention is inside a comment: code that was commented out.
    pub commented: bool,
    /// The scan saw this call in traffic. Set by the caller, which holds the traffic.
    pub seen: bool,
}

/// A `const`, `let` or `var` that holds a URL or a path, e.g. `API_BASE`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceConstant {
    pub name: String,
    pub value: String,
    pub script: String,
    pub line: usize,
}

/// A `ws://` or `wss://` URL written in a script.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceSocket {
    pub url: String,
    pub script: String,
    pub line: usize,
    pub commented: bool,
}

/// A query parameter that only a comment names, e.g. `?debug=1`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommentParam {
    /// `name=value` as the comment writes it.
    pub param: String,
    /// The last path the comment names before the parameter.
    pub path: Option<String>,
    pub script: String,
    pub line: usize,
}

/// A credential found in a script, a body or a request header. Masked: the value
/// itself is never held here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceSecret {
    pub kind: String,
    /// Where it was found, e.g. `/static/api.js response-body`.
    pub location: String,
    pub masked: String,
}

/// Everything the static pass found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceFindings {
    pub endpoints: Vec<SourceEndpoint>,
    pub constants: Vec<SourceConstant>,
    pub sockets: Vec<SourceSocket>,
    pub comment_params: Vec<CommentParam>,
    pub secrets: Vec<SourceSecret>,
}

impl SourceFindings {
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
            && self.constants.is_empty()
            && self.sockets.is_empty()
            && self.comment_params.is_empty()
            && self.secrets.is_empty()
    }
}

/// Stands for a part of a path that the script computes.
pub const ID: &str = "{id}";
/// The method of a call whose script does not say it, e.g. `fetch(url, options)`.
pub const UNKNOWN_METHOD: &str = "?";
/// Stands for a helper's own argument in the URL it asks for.
const HOLE: &str = "\0";

/// How much of one call, or of a helper before its request, is read.
const SPAN: usize = 4096;
/// The most helpers, values of one name, calls and functions that a pass reads, so that a
/// script written to be slow costs a bounded time.
const MAX_NAMES: usize = 200;
const MAX_CALLS: usize = 20_000;

/// A string literal in any of the three quotes, quotes included.
const LIT: &str = r#"'[^'\n]*'|"[^"\n]*"|`[^`]*`"#;
const IDENT: &str = r"[A-Za-z_$][\w$]*";
const VERBS: &str = "GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS";

fn re(source: &str) -> Regex {
    Regex::new(source).expect("the patterns are constants")
}

struct Patterns {
    /// `http.post(`: the method is the name.
    verb_call: Regex,
    /// `xhr.open('GET',`.
    xhr: Regex,
    /// `{ method: 'GET', path: '/api/v1/orders' }`, either order.
    descriptor: Regex,
    descriptor_rev: Regex,
    constant: Regex,
    /// The start of a literal that reads as a URL, or of a template like `${API}/users`.
    url_start: Regex,
    /// Before it, the variable or the key of an object that is given the literal.
    given: Regex,
    /// The start of `API = {`.
    owner: Regex,
    socket: Regex,
    /// `function api(path`, `api = async (path` or `api = path =>`.
    function: Regex,
    /// `method: 'POST'`, `method: on ? 'PUT' : 'DELETE'` or a `method` that is no literal.
    method_entry: Regex,
    /// A `method` that a function sets.
    method_set: Regex,
    /// The computed end of a URL that reads as its query, e.g. `query({ page })`.
    query: Regex,
    /// A variable that holds a whole path, not one segment of it.
    path_name: Regex,
    /// A URL with computed parts that still names its host and a segment.
    named_path: Regex,
    comment_param: Regex,
    comment_path: Regex,
}

static PATTERNS: LazyLock<Patterns> = LazyLock::new(|| Patterns {
    verb_call: re(r"\.(?P<verb>get|post|put|patch|delete|head)\("),
    xhr: re(&format!(r#"\.open\(\s*['"](?P<verb>(?i:{VERBS}))['"]\s*,"#)),
    descriptor: re(&format!(
        r#"\bmethod\s*:\s*['"](?P<verb>(?i:{VERBS}))['"]\s*,\s*(?:path|url|endpoint|uri)\s*:\s*(?P<lit>{LIT})"#
    )),
    descriptor_rev: re(&format!(
        r#"\b(?:path|url|endpoint|uri)\s*:\s*(?P<lit>{LIT})\s*,\s*method\s*:\s*['"](?P<verb>(?i:{VERBS}))['"]"#
    )),
    constant: re(&format!(
        r"\b(?:const|let|var)\s+(?P<name>{IDENT})\s*=\s*(?P<lit>{LIT})"
    )),
    url_start: re(r#"['"`](?:/[^/'"`\s]|https?:|\$\{[\w$.]+\}/)"#),
    given: re(&format!(
        r"(?:(?:\b(?:const|let|var)\s|,)\s*(?P<name>{IDENT})\s*=|(?P<key>{IDENT})\s*:)\s*$"
    )),
    owner: re(&format!(r"(?P<name>{IDENT})\s*=\s*$")),
    socket: re(r#"['"`](?P<url>wss?://[^'"`\s]+)['"`]"#),
    function: re(&format!(
        r"(?-u)(?:\bfunction\s+(?P<declared>{IDENT})\s*|(?P<name>{IDENT})\s*=\s*(?:async\b\s*)?(?:function\b\s*)?)(?P<open>\()\s*(?P<param>{IDENT})?|(?P<short>{IDENT})\s*=\s*(?:async\s+)?(?P<only>{IDENT})\s*=>"
    )),
    method_entry: re(&format!(
        r#"(?s)^['"]?method['"]?\s*(?:$|:\s*(?:(?:[^?]*\?\s*['"`](?P<then>(?i:{VERBS}))['"`]\s*:\s*)?['"`](?P<verb>(?i:{VERBS}))['"`]$)?)"#
    )),
    method_set: re(r"\.method\s*=[^=]|(?:^|[^.\w$])method\s*(?:[:,}]|=[^=])"),
    query: re(r"\?|\)$|(?i:query|params|search|qs)$"),
    path_name: re(r"(?i:path|url|uri|endpoint|route)$"),
    named_path: re(r"^(?:https?://[^/?#{]+)?/(?:\{id\}|[/.@~$-])*\w"),
    comment_param: re(r"[?&](?P<name>[A-Za-z_][\w-]*)=(?P<value>[\w.-]*)"),
    comment_path: re(r"/[A-Za-z0-9_][\w./-]*"),
});

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | 0x80..)
}

/// Where the string or the regex literal that opens at `at` ends. None when its line
/// ends first, or a regex is too long to be one.
fn literal_end(text: &[u8], at: usize) -> Option<usize> {
    let regex = text[at] == b'/';
    let (mut class, mut i) = (false, at + 1);
    while !(regex && i > at + SPAN / 8) {
        match *text.get(i)? {
            b'\n' => return None,
            b'\\' => i += 1,
            b'[' if regex => class = true,
            b']' => class = false,
            c if c == text[at] && !class => return Some(i + 1),
            _ => {}
        }
        i += 1;
    }
    None
}

/// Where the template literal that opens at `at` ends, the code and the templates inside
/// its `${}` included.
fn template_end(text: &[u8], at: usize) -> usize {
    let (mut open, mut i) = (vec![b'`'], at + 1);
    while let (Some(&inside), Some(&c)) = (open.last(), text.get(i)) {
        i += 1;
        match (inside, c) {
            (b'`', b'\\') => i += 1,
            (b'`', b'`') | (b'{', b'}') => drop(open.pop()),
            (b'`', b'$') if text.get(i) == Some(&b'{') => {
                open.push(b'{');
                i += 1;
            }
            (b'{', b'{' | b'`') => open.push(c),
            (b'{', b'\'' | b'"') => i = literal_end(text, i - 1).unwrap_or(i),
            _ => {}
        }
    }
    i.min(text.len())
}

/// Walks JavaScript token by token, white space left out: a comment, a string, a template,
/// a regex, a word or one other byte. Linear and without recursion, since a captured
/// script is untrusted input.
struct Tokens<'a> {
    text: &'a str,
    at: usize,
    /// The last token can end a value, so a `/` after it divides.
    value: bool,
}

impl<'a> Tokens<'a> {
    fn new(text: &'a str) -> Self {
        let (at, value) = (0, false);
        Self { text, at, value }
    }
}

impl Iterator for Tokens<'_> {
    /// The first byte and where the token stands. A comment's first byte is `#`.
    type Item = (u8, Range<usize>);

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = self.text.as_bytes();
        let rest = &bytes[self.at..];
        let start = self.at + rest.iter().position(|c| !c.is_ascii_whitespace())?;
        let comment = match bytes[start..] {
            [b'/', b'/', ..] => "\n",
            [b'/', b'*', ..] => "*/",
            _ => "",
        };
        if !comment.is_empty() {
            let end = self.text[start + 2..].find(comment);
            self.at = end.map_or(bytes.len(), |end| start + 2 + end + comment.len());
            return Some((b'#', start..self.at));
        }
        self.at = match bytes[start] {
            b'`' => template_end(bytes, start),
            b'/' if self.value => start + 1,
            b'\'' | b'"' | b'/' => literal_end(bytes, start).unwrap_or(start + 1),
            _ => {
                let word = bytes[start..].iter().take_while(|c| is_word(**c));
                start + word.count().max(1)
            }
        };
        self.value = match &bytes[start..self.at] {
            b"return" | b"typeof" | b"case" | b"in" | b"of" | b"else" | b"do" | b"void" => false,
            [c] => is_word(*c) || matches!(c, b')' | b']' | b'}'),
            _ => true,
        };
        Some((bytes[start], start..self.at))
    }
}

/// The start of `text`, at most [`SPAN`] bytes.
fn span(text: &str) -> &str {
    &text[..text.floor_char_boundary(SPAN)]
}

/// Where the first top-level byte of `stops` is in `text`, or the bracket that closes
/// what `text` stands in, or the end.
fn top(text: &str, stops: &[u8]) -> usize {
    let mut depth = 0_usize;
    for (token, at) in Tokens::new(text) {
        match token {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth > 0 => depth -= 1,
            b')' | b']' | b'}' => return at.start,
            c if depth == 0 && stops.contains(&c) => return at.start,
            _ => {}
        }
    }
    text.len()
}

/// The pieces of `text` between its top-level `sep`s, up to the bracket that closes it.
fn split_top(text: &str, sep: u8) -> Vec<&str> {
    let (mut pieces, mut rest) = (Vec::new(), text);
    loop {
        let end = top(rest, &[sep]);
        let mut piece = &rest[..end];
        while let Some((b'#', comment)) = Tokens::new(piece).next() {
            piece = &piece[comment.end..];
        }
        pieces.push(piece.trim());
        if rest.as_bytes().get(end) != Some(&sep) {
            return pieces;
        }
        rest = &rest[end + 1..];
    }
}

/// A function with a name.
struct Function<'a> {
    name: &'a str,
    /// Where the name stands.
    at: usize,
    /// Its first parameter.
    param: Option<&'a str>,
    code: Range<usize>,
}

/// One captured script: its URL and its text.
struct Source<'a> {
    url: &'a str,
    body: &'a str,
    /// Per byte of `body`: inside a comment.
    comment: Vec<bool>,
    /// The offset of every `\n` of `body`, so a line costs a search, not a count.
    newlines: Vec<usize>,
    /// Every `{}` of the code. The first one is the whole script.
    blocks: Vec<Range<usize>>,
    /// Where the innermost block changes, with the block from there on.
    scopes: Vec<(usize, usize)>,
    /// Read when a call is found: most scripts have none.
    functions: OnceCell<Vec<Function<'a>>>,
}

impl<'a> Source<'a> {
    fn new(url: &'a str, body: &'a str) -> Self {
        let mut comment = vec![false; body.len()];
        let whole = Range {
            start: 0,
            end: body.len(),
        };
        let (mut blocks, mut scopes) = (vec![whole], vec![(0, 0)]);
        let mut open = vec![0];
        for (token, at) in Tokens::new(body) {
            match token {
                b'#' => comment[at].fill(true),
                b'{' => {
                    open.push(blocks.len());
                    scopes.push((at.start, blocks.len()));
                    blocks.push(at.start..body.len());
                }
                b'}' if open.len() > 1 => {
                    blocks[open.pop().unwrap_or_default()].end = at.end;
                    scopes.push((at.end, open.last().copied().unwrap_or_default()));
                }
                _ => {}
            }
        }
        Self {
            url,
            body,
            comment,
            newlines: body.match_indices('\n').map(|(at, _)| at).collect(),
            blocks,
            scopes,
            functions: OnceCell::new(),
        }
    }

    fn line(&self, at: usize) -> usize {
        self.newlines.partition_point(|&n| n < at) + 1
    }

    fn commented(&self, at: usize) -> bool {
        self.comment.get(at).copied().unwrap_or(false)
    }

    /// The text outside comments, comments blanked.
    fn code(&self) -> String {
        self.body
            .char_indices()
            .map(|(at, c)| if self.commented(at) { ' ' } else { c })
            .collect()
    }

    /// The innermost block around `at`, itself when `at` is its `{`.
    fn block(&self, at: usize) -> &Range<usize> {
        let next = self.scopes.partition_point(|&(from, _)| from <= at);
        &self.blocks[self.scopes[next - 1].1]
    }

    /// The functions around `at` whose name is at most [`SPAN`] bytes before it, the
    /// outermost first.
    fn functions_around(&self, at: usize) -> Vec<&Function<'a>> {
        let all = self.functions.get_or_init(|| {
            let headers = PATTERNS.function.captures_iter(self.body).take(MAX_CALLS);
            headers.filter_map(|caps| self.function(&caps)).collect()
        });
        let near = all.partition_point(|f| f.at + SPAN < at)..all.partition_point(|f| f.at < at);
        all[near].iter().filter(|f| f.code.contains(&at)).collect()
    }

    fn function(&self, caps: &Captures<'a>) -> Option<Function<'a>> {
        let name = ["declared", "name", "short"]
            .iter()
            .find_map(|name| caps.name(name))?;
        let mut start = caps.get(0)?.end();
        if let Some(open) = caps.name("open") {
            let signature = span(&self.body[open.end()..]);
            start = open.end() + top(signature, b"") + 1;
            let code = self.body.get(start..)?.trim_start();
            let block = code.starts_with('{').then_some(code);
            start = self.body.len() - code.strip_prefix("=>").or(block)?.len();
        }
        start = self.body.len() - self.body[start..].trim_start().len();
        let code = &self.body[start..];
        let code = if code.starts_with('{') {
            self.block(start).clone()
        } else {
            start..start + top(span(code), b",;")
        };
        let param = caps.name("param").or(caps.name("only"));
        Some(Function {
            name: name.as_str(),
            at: name.start(),
            param: param.map(|param| param.as_str()),
            code,
        })
    }
}

/// Where a name is known: one block of one script.
#[derive(Clone, PartialEq, Eq)]
struct Scope {
    script: usize,
    block: Range<usize>,
}

impl Scope {
    /// Whether `name` of this scope is the one meant at `at` of `script`. Scripts share the
    /// top level, but the short names of minified code mean another thing in each.
    fn covers(&self, name: &str, script: usize, at: usize, sources: &[Source]) -> bool {
        if self.script == script {
            self.block.contains(&at)
        } else {
            self.block == sources[self.script].blocks[0] && name.len() > 2
        }
    }
}

/// The names that are given a URL, each with where it is known and the URL.
#[derive(Default)]
struct Constants(HashMap<String, Vec<(Scope, String)>>);

impl Constants {
    /// In the order of the scripts, so a constant can start with an earlier one.
    fn new(sources: &[Source]) -> Self {
        let mut constants = Self::default();
        for (script, src) in sources.iter().enumerate() {
            let before = |at: usize| {
                &src.body[src.body.floor_char_boundary(at.saturating_sub(SPAN / 16))..at]
            };
            for at in PATTERNS
                .url_start
                .find_iter(src.body)
                .map(|start| start.start())
            {
                let Some(caps) = PATTERNS.given.captures(before(at)) else {
                    continue;
                };
                let (bytes, mut block) = (src.body.as_bytes(), src.block(at));
                let end = match bytes[at] {
                    b'`' => template_end(bytes, at),
                    _ => literal_end(bytes, at).unwrap_or(at + 1),
                };
                let mut name = caps
                    .name("name")
                    .map_or("", |name| name.as_str())
                    .to_owned();
                if let Some(key) = caps.name("key") {
                    // `API.orders` for the key of `const API = { orders: '/api/orders' }`.
                    let Some(owner) = PATTERNS.owner.captures(before(block.start)) else {
                        continue;
                    };
                    name = format!("{}.{}", &owner["name"], key.as_str());
                    block = src.block(block.start.saturating_sub(1));
                }
                let start = |name: &str| constants.get(name, script, at, sources);
                let url = url_of(&src.body[at..end], None, start);
                let scope = Scope {
                    script,
                    block: block.clone(),
                };
                let known = constants.0.entry(name).or_default();
                if let Some(url) = url
                    && !src.commented(at)
                    && known.len() < MAX_NAMES
                {
                    known.push((scope, url));
                }
            }
        }
        constants
    }

    /// The value at `at` of `script`: from the innermost block of that script, else from
    /// another script. The first of equals, so a second assignment does not replace a
    /// constant.
    fn get(&self, name: &str, script: usize, at: usize, sources: &[Source]) -> Option<String> {
        let known = self.0.get(name)?.iter();
        known
            .filter(|(scope, _)| scope.covers(name, script, at, sources))
            .min_by_key(|(scope, _)| (scope.script != script, scope.block.len()))
            .map(|(_, url)| url.clone())
    }
}

fn unquote(lit: &str) -> &str {
    lit.get(1..lit.len().saturating_sub(1)).unwrap_or_default()
}

/// One part of a URL expression: text the script spells out, or code it runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Piece<'a> {
    Text(&'a str),
    Code(&'a str),
}

fn piece(code: &str) -> Piece<'_> {
    let quoted = code.starts_with(['\'', '"']);
    if quoted && literal_end(code.as_bytes(), 0) == Some(code.len()) {
        Piece::Text(unquote(code))
    } else {
        Piece::Code(code)
    }
}

/// The parts of `'/a/' + b` and of `` `/a/${b}` ``, in order.
fn pieces(expr: &str) -> Vec<Piece<'_>> {
    let mut out = Vec::new();
    for term in split_top(expr, b'+') {
        if !term.starts_with('`') || template_end(term.as_bytes(), 0) != term.len() {
            out.push(piece(term));
            continue;
        }
        let mut rest = unquote(term);
        while let Some((text, code)) = rest.split_once("${") {
            let end = top(code, b"");
            out.extend([Piece::Text(text), piece(code[..end].trim())]);
            rest = code.get(end + 1..).unwrap_or_default();
        }
        out.push(Piece::Text(rest));
    }
    out.retain(|piece| *piece != Piece::Text(""));
    out
}

/// The URL that `expr` builds, or None when its start is not known. The code that is
/// `param` reads [`HOLE`], other code in the path [`ID`]. A computed query is left out.
/// `constant` gives the URL a name stands for.
fn url_of(
    expr: &str,
    param: Option<&str>,
    constant: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let parts = pieces(expr);
    let mut url = String::new();
    for (i, part) in parts.iter().enumerate() {
        let code = match part {
            Piece::Text(text) => {
                url.push_str(text);
                continue;
            }
            Piece::Code(code) => *code,
        };
        let segment = url.ends_with(|c: char| !c.is_alphanumeric() && !matches!(c, '}' | '\0'));
        if url.contains('?') {
            continue;
        } else if Some(code) == param && !segment {
            url.push_str(HOLE);
        } else if i == 0 {
            url = constant(code)?;
        } else if PATTERNS.path_name.is_match(code) {
            // `${BASE}/${path}`: the path is not known here.
            return None;
        } else if segment {
            url.push_str(ID);
        } else if PATTERNS.query.is_match(code) {
            // `/api/users${query({ page })}`: the path ends here.
            break;
        } else {
            return None;
        }
    }
    (!url.is_empty()).then_some(url)
}

/// The methods that the options in `args` name: None when they name none, and an empty
/// list when the script does not say it. Also whether they are options that the function
/// around the call got or built, so that its caller can name one. `inside` is the text of
/// that function before the call.
fn named_methods(args: &[&str], inside: &str) -> (Option<Vec<String>>, bool) {
    let (mut unclear, mut open) = (false, false);
    let mut passed = |code: &str| {
        let code = code.trim_start_matches(['.', '(']);
        let name = &code[..code.bytes().take_while(|c| is_word(*c)).count()];
        if Tokens::new(inside).any(|(_, at)| &inside[at] == name) {
            open = true;
        } else if name.starts_with(|c: char| !c.is_ascii_digit())
            && !matches!(name, "null" | "undefined" | "true" | "false" | "void")
        {
            unclear = true;
        }
    };
    for arg in args {
        let Some(inner) = arg.strip_prefix('{') else {
            passed(arg);
            continue;
        };
        let mut named = None;
        for entry in split_top(inner, b',') {
            if let Some(caps) = PATTERNS.method_entry.captures(entry) {
                let verbs = [caps.name("then"), caps.name("verb")];
                let verbs = verbs.iter().flatten();
                named = Some(verbs.map(|verb| verb.as_str().to_uppercase()).collect());
            } else if entry.starts_with("...") {
                // It can replace a method before it.
                named = None;
                passed(entry);
            }
        }
        if named.is_some() {
            return (named, false);
        }
        if !arg.ends_with('}') {
            // Options cut off at the span can name it later.
            return (Some(Vec::new()), false);
        }
    }
    (unclear.then(Vec::new), open)
}

/// Matches where a script gives `name` a meaning of its own: a declaration, a
/// destructuring, an assignment or a parameter.
fn binding(name: &str) -> Regex {
    let name = regex::escape(name);
    re(&format!(
        r"\b(?:function|const|let|var)\s+{name}\s*[=(;,]|(?:^|[^.\w$]){name}\s*(?:=[^=>]|(?:,[^()]*)?\)\s*(?:=>|\{{)|(?:,[^(){{}}]*)?\}}\s*=[^=])"
    ))
}

/// `fetch`, or a function of the page that hands its first parameter on to one.
#[derive(Clone)]
struct Helper<'a> {
    name: &'a str,
    /// Where it is known. None for `fetch` itself.
    scope: Option<Scope>,
    /// The URL it asks for, with [`HOLE`] for its argument.
    form: String,
    /// The methods of a call that names none. Empty when that is not certain.
    methods: Vec<String>,
    /// A call can name another method in its options.
    open: bool,
}

/// One call that a script names.
struct Call {
    script: usize,
    at: usize,
    /// Empty: not certain, which is never written as GET.
    methods: Vec<String>,
    url: String,
}

/// One row per method and URL, in the order of the page.
fn endpoints(sources: &[Source], mut calls: Vec<Call>) -> Vec<SourceEndpoint> {
    calls.retain(|call| {
        is_endpoint(&call.url)
            && (!call.url.contains(ID) || PATTERNS.named_path.is_match(&call.url))
    });
    calls.sort_by_key(|call| (call.script, call.at));
    let mut rows: Vec<SourceEndpoint> = Vec::new();
    let mut index = HashMap::new();
    for mut call in calls {
        let src = &sources[call.script];
        let commented = src.commented(call.at);
        if call.methods.is_empty() {
            call.methods.push(UNKNOWN_METHOD.to_owned());
        }
        for method in call.methods {
            let row = *index
                .entry((method.clone(), call.url.clone()))
                .or_insert(rows.len());
            if let Some(known) = rows.get_mut(row) {
                // One mention in code is enough to call it live code.
                known.commented &= commented;
                continue;
            }
            rows.push(SourceEndpoint {
                method,
                url: call.url.clone(),
                script: src.url.to_owned(),
                line: src.line(call.at),
                commented,
                seen: false,
            });
        }
    }
    rows
}

/// A path from the site's root or an http URL. `//cdn` and plain words are not.
fn is_endpoint(url: &str) -> bool {
    (url.starts_with('/') && !url.starts_with("//"))
        || url.starts_with("http://")
        || url.starts_with("https://")
}

fn is_url_value(value: &str) -> bool {
    is_endpoint(value) || value.starts_with("ws://") || value.starts_with("wss://")
}

/// Every call of `fetch` and of the functions that wrap it.
fn helper_calls(sources: &[Source], constants: &Constants) -> Vec<Call> {
    let mut helpers = vec![Helper {
        name: "fetch",
        scope: None,
        form: HOLE.to_owned(),
        methods: vec!["GET".to_owned()],
        open: true,
    }];
    let mut calls = Vec::new();
    let (mut next, mut read, mut changed) = (0, 0, false);
    while let Some(helper) = helpers.get(next).cloned() {
        next += 1;
        let name = helper.name;
        // `api(`, not `x.api(`. `fetch` is also `window.fetch(`.
        let before = if helper.scope.is_some() {
            r"(?:^|[^.\w$])"
        } else {
            r"\b"
        };
        let call = re(&format!(r"{before}{}\(", regex::escape(name)));
        let binds = binding(name);
        for (script, src) in sources.iter().enumerate() {
            let mut own = None;
            for at in call.find_iter(src.body).map(|call| call.end()) {
                let start = at - 1 - name.len();
                let around = src.functions_around(start);
                if let Some(scope) = &helper.scope {
                    // A comment names only what main always read there: `fetch` itself.
                    if src.commented(start) || !scope.covers(name, script, start, sources) {
                        continue;
                    }
                    // Another script can have a function of its own with this name, and a
                    // function a parameter or a variable.
                    let other = scope.script != script;
                    let mut inner = around
                        .iter()
                        .filter(|f| other || scope.block.contains(&f.at));
                    let from = inner.next().map_or(start, |f| f.at + f.name.len());
                    if (other && *own.get_or_insert_with(|| binds.is_match(src.body)))
                        || binds.is_match(&src.body[from..start])
                    {
                        continue;
                    }
                }
                read += 1;
                if read > MAX_CALLS {
                    break;
                }
                let args = split_top(span(&src.body[at..]), b',');
                let constant = |name: &str| constants.get(name, script, start, sources);
                // The innermost function whose first parameter is the path wraps this call.
                let wrapper = around.iter().rev().find_map(|f| {
                    let form = url_of(args[0], Some(f.param?), constant)?;
                    form.contains(HOLE).then_some((f, f.param?, form))
                });
                let inside = wrapper
                    .as_ref()
                    .map_or("", |(f, ..)| &src.body[f.at..start]);
                let options = if helper.open { &args[1..] } else { &[] };
                let (named, open) = named_methods(options, inside);
                let Some((f, param, form)) = wrapper else {
                    if let Some(url) = url_of(args[0], None, constant) {
                        let url = helper.form.replace(HOLE, &url);
                        calls.push(Call {
                            script,
                            at: start,
                            methods: named.unwrap_or_else(|| helper.methods.clone()),
                            url,
                        });
                    }
                    continue;
                };
                let call = f.at..at + top(span(&src.body[at..]), b"");
                let methods = match named {
                    Some(methods) => methods,
                    // The function can set one itself in the options it hands on.
                    None if open && PATTERNS.method_set.is_match(&src.body[call]) => Vec::new(),
                    None => helper.methods.clone(),
                };
                let block = src.block(f.at).clone();
                let scope = Some(Scope { script, block });
                let same = |h: &&mut Helper| h.name == f.name && h.scope == scope;
                if let Some(known) = helpers.iter_mut().find(same) {
                    // It asks in two ways, so neither method is certain.
                    let unclear = !known.methods.is_empty() && known.methods != methods;
                    changed |= unclear || (open && !known.open);
                    known.open |= open;
                    if unclear {
                        known.methods.clear();
                    }
                } else if helpers.len() < MAX_NAMES
                    // The path it is given is the path it asks for.
                    && !binding(param).is_match(&src.body[f.code.start..start])
                {
                    let (name, form) = (f.name, helper.form.replace(HOLE, &form));
                    helpers.push(Helper {
                        name,
                        scope,
                        form,
                        methods,
                        open,
                    });
                }
            }
        }
        if next == helpers.len() && std::mem::take(&mut changed) {
            // The calls of a helper that changed, and of those that ask through it, are
            // read again.
            (next, calls) = (0, Vec::new());
        }
    }
    calls
}

/// The static pass over `scripts`, each `(url, body)`. Secrets are left to the
/// caller, which also sees request headers.
pub fn scan_sources(scripts: &[(&str, &str)]) -> SourceFindings {
    let p = &*PATTERNS;
    let sources: Vec<Source> = scripts
        .iter()
        .map(|&(url, body)| Source::new(url, body))
        .collect();
    let mut found = SourceFindings::default();

    let mut named = HashSet::new();
    for src in &sources {
        for caps in p.constant.captures_iter(src.body) {
            let whole = caps.get(0).expect("group 0");
            let value = unquote(&caps["lit"]);
            // A script fetched twice names its constants twice.
            if src.commented(whole.start())
                || !is_url_value(value)
                || !named.insert((caps["name"].to_owned(), value.to_owned()))
            {
                continue;
            }
            found.constants.push(SourceConstant {
                name: caps["name"].to_owned(),
                value: value.to_owned(),
                script: src.url.to_owned(),
                line: src.line(whole.start()),
            });
        }
    }

    // Constants first: a call in one script can use a constant of another.
    let constants = Constants::new(&sources);
    let mut calls = helper_calls(&sources, &constants);
    for (script, src) in sources.iter().enumerate() {
        let mut add = |at: usize, verb: &str, url: Option<String>| {
            calls.extend(url.map(|url| Call {
                script,
                at,
                methods: vec![verb.to_uppercase()],
                url,
            }));
        };
        let verbs = [&p.verb_call, &p.xhr].map(|pattern| pattern.captures_iter(src.body));
        for caps in verbs.into_iter().flatten().take(MAX_CALLS) {
            let whole = caps.get(0).expect("group 0");
            let args = split_top(span(&src.body[whole.end()..]), b',');
            let constant = |name: &str| constants.get(name, script, whole.start(), &sources);
            add(
                whole.start(),
                &caps["verb"],
                url_of(args[0], None, constant),
            );
        }
        for pattern in [&p.descriptor, &p.descriptor_rev] {
            for caps in pattern.captures_iter(src.body) {
                let at = caps.get(0).expect("group 0").start();
                let constant = |name: &str| constants.get(name, script, at, &sources);
                add(at, &caps["verb"], url_of(&caps["lit"], None, constant));
            }
        }
    }
    found.endpoints = endpoints(&sources, calls);

    let mut sockets = HashSet::new();
    for src in &sources {
        for caps in p.socket.captures_iter(src.body) {
            let at = caps.get(0).expect("group 0").start();
            let url = caps["url"].to_owned();
            if sockets.insert(url.clone()) {
                found.sockets.push(SourceSocket {
                    url,
                    script: src.url.to_owned(),
                    line: src.line(at),
                    commented: src.commented(at),
                });
            }
        }
    }

    found.comment_params = comment_params(&sources);
    found
}

/// Query parameters a comment names that no code names (`name=` nowhere outside a
/// comment), each with the last path the comment names before it.
fn comment_params(sources: &[Source]) -> Vec<CommentParam> {
    let p = &*PATTERNS;
    let code: String = sources.iter().map(Source::code).collect();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for src in sources {
        for (start, text) in comment_spans(src) {
            for caps in p.comment_param.captures_iter(text) {
                let name = &caps["name"];
                if code.contains(&format!("{name}=")) || !seen.insert(name.to_owned()) {
                    continue;
                }
                let at = caps.get(0).expect("group 0").start();
                let path = p
                    .comment_path
                    .find_iter(&text[..at])
                    .last()
                    .map(|m| m.as_str().to_owned());
                out.push(CommentParam {
                    param: format!("{name}={}", &caps["value"]),
                    path,
                    script: src.url.to_owned(),
                    line: src.line(start + at),
                });
            }
        }
    }
    out
}

/// Each run of comment bytes with its start offset.
fn comment_spans<'a>(src: &'a Source) -> Vec<(usize, &'a str)> {
    let mut spans = Vec::new();
    let mut start = None;
    for at in 0..=src.body.len() {
        match (start, src.commented(at)) {
            (None, true) => start = Some(at),
            (Some(from), false) => {
                spans.push((from, &src.body[from..at]));
                start = None;
            }
            _ => {}
        }
    }
    spans
}

/// The inline `<script>` blocks of an HTML document: no `src`, not empty, and
/// JavaScript (no `type`, a JavaScript type or `module`; JSON and templates are not).
/// Each with the 1-based line of the document its text starts on.
pub fn inline_scripts(html: &str) -> Vec<(usize, &str)> {
    static SCRIPT: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?is)<script\b(?P<attrs>[^>]*)>(?P<body>.*?)</script\s*>"));
    static SRC: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bsrc\s*="));
    static TYPE: LazyLock<Regex> =
        LazyLock::new(|| re(r#"(?i)\btype\s*=\s*["']?(?P<type>[^"'\s>]*)"#));
    let javascript = |attrs: &str| {
        TYPE.captures(attrs).is_none_or(|caps| {
            let kind = caps["type"].to_ascii_lowercase();
            kind.is_empty()
                || kind == "module"
                || kind.ends_with("javascript")
                || kind.ends_with("ecmascript")
        })
    };
    SCRIPT
        .captures_iter(html)
        .filter(|caps| !SRC.is_match(&caps["attrs"]) && javascript(&caps["attrs"]))
        .filter_map(|caps| {
            let body = caps.name("body")?;
            (!body.as_str().trim().is_empty()).then(|| {
                let line = html[..body.start()].matches('\n').count() + 1;
                (line, body.as_str())
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const INLINE: &str = "
  // Internal: /api/users also takes ?debug=1 for internal fields.
  fetch('/api/users', { headers: { 'X-Api-Key': API_KEY } })
    .then((r) => r.json());
  document.getElementById('login').addEventListener('submit', (event) => {
    const form = new FormData(event.target);
    http.post('/api/login', { email: form.get('email') });
  });
";

    const API_JS: &str = "
const API_BASE = 'http://127.0.0.1:8120/api/v1';
const http = {
  request(method, url, body) { return fetch(url, { method }); },
  get(url) { return this.request('GET', url); },
};
const ENDPOINTS = {
  orders: { method: 'GET', path: '/api/v1/orders' },
  invoices: { method: 'POST', path: '/api/v1/invoices' },
};
// GET /api/products?category=all
function loadProducts() { xhr.open('GET', '/api/products?category=all'); }
function loadSettings() { return http.get(API_BASE + '/settings'); }
function saveProfile(p) { return http.put('/api/profile', p); }
function signOut() { return http.delete('/api/sessions/current'); }
const GRAPHQL_URL = '/graphql';
function loadViewer() { return http.post(GRAPHQL_URL, { query: '{ viewer { id } }' }); }
const LIVE_WS_URL = 'ws://127.0.0.1:8120/ws/live';
// http.post('/api/admin/export', { format: 'csv' });
fetch('/api/items', { method: 'DELETE' });
";

    fn scan() -> SourceFindings {
        // api.js twice: a page can fetch a script more than once.
        scan_sources(&[
            ("/#inline-script-2", INLINE),
            ("/static/api.js", API_JS),
            ("/static/api.js", API_JS),
        ])
    }

    fn calls(found: &SourceFindings) -> Vec<(String, String, bool)> {
        found
            .endpoints
            .iter()
            .map(|e| (e.method.clone(), e.url.clone(), e.commented))
            .collect()
    }

    #[test]
    fn finds_every_call_form_with_its_method() {
        let found = calls(&scan());
        let expect = |method: &str, url: &str, commented: bool| {
            assert!(
                found.contains(&(method.to_owned(), url.to_owned(), commented)),
                "{method} {url} missing from {found:?}"
            );
        };
        expect("GET", "/api/users", false);
        expect("POST", "/api/login", false);
        expect("GET", "/api/v1/orders", false);
        expect("POST", "/api/v1/invoices", false);
        expect("GET", "/api/products?category=all", false);
        expect("GET", "http://127.0.0.1:8120/api/v1/settings", false);
        expect("PUT", "/api/profile", false);
        expect("DELETE", "/api/sessions/current", false);
        expect("POST", "/graphql", false);
        expect("DELETE", "/api/items", false);
        expect("POST", "/api/admin/export", true);
    }

    #[test]
    fn skips_calls_that_are_not_endpoints() {
        let found = calls(&scan());
        // `form.get('email')` and the client's own `fetch(url, …)`.
        assert!(
            found
                .iter()
                .all(|(_, url, _)| url.starts_with('/') || url.starts_with("http"))
        );
        assert_eq!(found.len(), 11, "{found:?}");
    }

    /// `METHOD url` of every row of one script, in order.
    fn rows(script: &str) -> Vec<String> {
        rows_of(&[("/app.js", script)])
    }

    fn rows_of(scripts: &[(&str, &str)]) -> Vec<String> {
        let found = scan_sources(scripts).endpoints;
        let row = |e: SourceEndpoint| format!("{} {}", e.method, e.url);
        found.into_iter().map(row).collect()
    }

    #[test]
    fn a_function_that_hands_its_first_parameter_to_fetch_is_a_call() {
        // The name says nothing: `load` calls the API and `api` does not.
        let script = "
async function load(where, options = {}) {
  const headers = { ...(options.headers || {}) };
  const answer = await fetch(where, { ...options, headers });
  return answer.json();
}
const api = (name) => names.push(name);
const send = (where, body) => load(where, { method: 'POST', body: JSON.stringify(body) });
const text = async where => (await fetch(where)).text();
load('/api/cart');
load('/api/account', { method: 'DELETE', body: { method: 'card' } });
send('/api/pay', { method: 'card' });
text('/api/terms');
api('/api/none');
";
        assert_eq!(
            rows(script),
            [
                "GET /api/cart",
                "DELETE /api/account",
                "POST /api/pay",
                "GET /api/terms",
            ]
        );
    }

    #[test]
    fn a_helper_adds_its_base_to_the_path() {
        let bases = [
            "const go = (path) => fetch(`${BASE}${path}`);",
            "const go = (path) => fetch(BASE + path);",
            "const go = function (path) { return fetch(`${API.root}${path}`); };",
        ];
        for go in bases {
            let script = format!(
                "const BASE = '/v1'; const API = {{ root: '/v1' }};\n{go}\ngo('/users'); go(`/users/${{id}}`);"
            );
            assert_eq!(
                rows(&script),
                ["GET /v1/users", "GET /v1/users/{id}"],
                "{go}"
            );
        }
        // The base is not known, or the path is not the first parameter.
        assert!(rows("const go = (path) => fetch(env.base + path); go('/users');").is_empty());
        assert!(rows("const B = '/v1'; const go = (a, path) => fetch(`${B}/${path}`);").is_empty());
    }

    #[test]
    fn a_template_path_keeps_its_place_for_what_the_script_computes() {
        let cases = [
            (
                "fetch(`/api/users/${user.id}/posts`)",
                "GET /api/users/{id}/posts",
            ),
            (
                "fetch('/api/users/' + encodeURIComponent(name))",
                "GET /api/users/{id}",
            ),
            ("fetch(`/api/users/${id}.json`)", "GET /api/users/{id}.json"),
            (
                "const url = `/api/users/${id}`\nfetch(url)",
                "GET /api/users/{id}",
            ),
            (
                "const API = '/api/users'; http.get(`${API}/${id}`)",
                "GET /api/users/{id}",
            ),
            (
                "const user = (id) => fetch(`/api/users/${id}`)",
                "GET /api/users/{id}",
            ),
            (
                "fetch(`/api/users${query({ page: { n: 1 } })}`)",
                "GET /api/users",
            ),
            (
                "fetch(`/api/users?q=${text}&page=${n}`)",
                "GET /api/users?q=&page=",
            ),
            (
                "fetch(`/api/users/${id}/posts${more ? `?after=${more}` : ''}`)",
                "GET /api/users/{id}/posts",
            ),
        ];
        for (script, row) in cases {
            assert_eq!(rows(script), [row], "{script}");
        }
    }

    #[test]
    fn a_url_whose_start_is_not_known_is_left_out() {
        for script in [
            "fetch(`${base}/api/users`)",
            "fetch(config.url + '/users')",
            "fetch(paths[0])",
            "fetch(`https://${host}/api`)",
            "fetch(`/${page}`)",
            "http.get(`/*! ${name} */`)",
            "const API = '/api'; fetch(`${API}${rest}`)",
            "const API = '/api'; const list = ({ path }) => fetch(`${API}/${path}`)",
        ] {
            assert_eq!(rows(script), Vec::<String>::new(), "{script}");
        }
    }

    #[test]
    fn a_method_that_is_not_certain_is_never_get() {
        const API: &str = "const api = (path, options = {}) => fetch(path, { ...options });\n";
        let cases: [(&str, &[&str]); 9] = [
            (
                "api('/a', { method: on ? 'DELETE' : 'PUT' })",
                &["DELETE /a", "PUT /a"],
            ),
            ("api('/a', options)", &["? /a"]),
            ("api('/a', { ...options })", &["? /a"]),
            ("api('/a', { method })", &["? /a"]),
            ("api('/a', { method: verb(), body })", &["? /a"]),
            ("fetch('/a', init)", &["? /a"]),
            ("api('/a', { // new\n method: 'POST' })", &["POST /a"]),
            ("api('/a', { headers: { method: 'POST' } })", &["GET /a"]),
            ("api('/a')", &["GET /a"]),
        ];
        for (call, expect) in cases {
            assert_eq!(rows(&format!("{API}{call}")), expect, "{call}");
        }
    }

    #[test]
    fn a_helper_can_set_the_method_itself() {
        let cases: [(&str, &[&str]); 10] = [
            (
                "const go = (p, method, body) => fetch(p, { method, body }); go('/a', 'PUT', b); go('/b')",
                &["? /a", "? /b"],
            ),
            (
                "function go(p, verb = 'GET') { return fetch(p, { method: verb }); } go('/a', 'PATCH')",
                &["? /a"],
            ),
            (
                "const go = (p, o) => fetch(p, { method: o.method || 'GET' }); go('/a')",
                &["? /a"],
            ),
            (
                "const go = (p, b) => fetch(p, { method: b ? 'POST' : 'GET' }); go('/a')",
                &["POST /a", "GET /a"],
            ),
            (
                "function go(p, o) { if (o.body) o.method = 'POST'; return fetch(p, o); } go('/a')",
                &["? /a"],
            ),
            (
                "const POST = { method: 'POST' }; const go = (p) => fetch(p, POST); go('/a')",
                &["? /a"],
            ),
            (
                "const go = (p, o) => !o ? fetch(p) : fetch(p, o); go('/a', { method: 'PUT' }); go('/b')",
                &["PUT /a", "GET /b"],
            ),
            (
                "function go(p, b) { return b ? post(p, b) : fetch(p); } go('/a', b);
                 function post(p, b) { return fetch(p, { method: 'POST', body: b }); }",
                &["? /a"],
            ),
            (
                "const go = (p) => api(p); go('/a'); const api = (p, b) => b ? send(p) : fetch(p);
                 const send = (p) => fetch(p, { method: 'POST' });",
                &["? /a"],
            ),
            (
                "const go = (p, o) => fetch(p, { method: 'POST', ...o }); go('/a'); go('/b', { method: 'PUT' })",
                &["? /a", "PUT /b"],
            ),
        ];
        for (script, expect) in cases {
            assert_eq!(rows(script), expect, "{script}");
        }
    }

    #[test]
    fn a_helper_call_in_a_comment_is_ignored() {
        let script = "
const api = (path) => fetch(path);
// api('/api/old');
/* api(`/api/older/${id}`) */
const quote = /['\"`]/g; // it's not a string
api('/api/live');
";
        assert_eq!(rows(script), ["GET /api/live"]);
    }

    #[test]
    fn what_only_looks_like_a_call_is_not_an_endpoint() {
        let scripts = [
            // A router, translation keys, files, class names and pages.
            "const post = (path, handler) => routes.push({ path, handler }); post('/users', save);",
            "const t = (key) => messages[key] ?? key; t('/home/title');",
            "const load = (src) => { const img = new Image(); img.src = src; }; load('/img/a.png');",
            "const cls = (...names) => names.join(' '); cls('/w-1/2', 'px-2');",
            "const open = (path) => history.pushState(null, '', path); open('/account');",
            // The path is changed before it is asked for.
            "const api = (path) => { path = sign(path); return fetch(path); }; api('/users');",
        ];
        for script in scripts {
            assert_eq!(rows(script), Vec::<String>::new(), "{script}");
        }
    }

    #[test]
    fn a_helper_is_known_only_where_its_name_means_it() {
        const API: &str = "const post = (path) => fetch(path, { method: 'POST' });";
        let both = |other: &str| rows_of(&[("/api.js", API), ("/other.js", other)]);
        assert_eq!(both("post('/api/a');"), ["POST /api/a"]);
        assert!(both("const { get, post } = router; post('/a', page);").is_empty());
        assert!(both("function post(path) { pages.push(path); } post('/a');").is_empty());
        // A parameter and a local of the same name.
        let shadowed = format!(
            "{API}\nfunction routes(app, post) {{ post('/a', page); }}\n\
             const more = () => {{ const post = router(); post('/b'); }};"
        );
        assert!(rows(&shadowed).is_empty());
        // A helper of one function, and the short names of minified scripts.
        assert!(rows("function a() { const go = (p) => fetch(p); } go('/a');").is_empty());
        let short = [("/1.js", "const a=e=>fetch(e);"), ("/2.js", "a('/x')")];
        assert!(rows_of(&short).is_empty());
    }

    #[test]
    fn reads_a_minified_script() {
        // As esbuild 0.27 writes it: one line, one letter names, `,` between constants.
        let script = r#"(()=>{const i=/["'`]/g,n="/api",h={list:"/api/orders"};async function o(t,e={}){const a={...e.headers||{}},s=await fetch(t,{...e,headers:a});return s.json()}const d=(t,e)=>o(t,{method:"POST",body:JSON.stringify(e)}),T=t=>o(t,{method:"DELETE"});function u(t){const e=c();return e("/not/a/call"),o(`/api/users/${t}${f({q:t})}`)}d("/api/pay",{method:"card"}),T(`${n}/items/${x.id}`),o(h.list),o(`${n}/like/${x}`,{method:x?"DELETE":"PUT"})})();"#;
        assert_eq!(
            rows(script),
            [
                "GET /api/users/{id}",
                "POST /api/pay",
                "DELETE /api/items/{id}",
                "GET /api/orders",
                "DELETE /api/like/{id}",
                "PUT /api/like/{id}",
            ]
        );
    }

    #[test]
    fn a_script_written_to_be_slow_does_not_stop_the_pass() {
        let unit = "a=(e)=>fetch(e),a('/x'),(/[`${";
        let found = scan_sources(&[("/a.js", &unit.repeat(4_000))]);
        assert!(found.endpoints.len() < 10);
    }

    /// The site copies of `test-fixtures/api-scan-sites` against their ground truth. Main
    /// before helpers and templates: 1 of 180.
    #[test]
    fn names_the_apis_of_the_site_copies() {
        let copies = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-fixtures/api-scan-sites"
        );
        // Site, endpoints named, endpoints of the site, rows that are no endpoint of it.
        let expect = [
            ("admin", 15, 17, 0),
            ("board", 19, 19, 0),
            ("booking", 18, 18, 0),
            ("feed", 23, 24, 0),
            ("mail", 18, 20, 0),
            ("map", 15, 17, 0),
            ("search", 12, 15, 0),
            ("shop", 26, 26, 0),
            ("video", 21, 24, 0),
        ];
        let (mut hidden, mut dangerous) = ((0, 0), (0, 0));
        for (site, named, all, wrong) in expect {
            let dir = std::path::Path::new(copies).join(site);
            let read = |path: std::path::PathBuf| std::fs::read_to_string(path).unwrap();
            let mut scripts = vec![read(dir.join("app.js"))];
            for asset in std::fs::read_dir(dir.join("assets")).into_iter().flatten() {
                scripts.push(read(asset.unwrap().path()));
            }
            let scripts: Vec<(&str, &str)> = scripts.iter().map(|s| (site, s.as_str())).collect();
            let found = scan_sources(&scripts).endpoints;
            let truth: serde_json::Value =
                serde_json::from_str(&read(dir.join("ground-truth.json"))).unwrap();
            let truth = truth["endpoints"].as_array().unwrap();
            // A `{name}` of the truth is any segment, or `{id}.txt` beside its ending.
            let same = |e: &SourceEndpoint, api: &serde_json::Value| {
                let path = e.url.split('?').next().unwrap();
                let parts =
                    |path: &str| -> Vec<String> { path.split('/').map(str::to_owned).collect() };
                let (ours, theirs) = (parts(path), parts(api["path"].as_str().unwrap()));
                e.method == api["method"]
                    && ours.len() == theirs.len()
                    && ours.iter().zip(&theirs).all(|(our, their)| {
                        let ending = their.split_once('}').map(|(_, ending)| ending);
                        our == their || ending.is_some_and(|ending| our.ends_with(ending))
                    })
            };
            let hits: Vec<_> = truth
                .iter()
                .filter(|api| found.iter().any(|e| same(e, api)))
                .collect();
            let no_api = found
                .iter()
                .filter(|e| !truth.iter().any(|api| same(e, api)));
            assert_eq!(
                (hits.len(), truth.len(), no_api.count()),
                (named, all, wrong),
                "{site}"
            );
            let count = |apis: &mut dyn Iterator<Item = &serde_json::Value>, key: &str| {
                apis.filter(|api| api["how"] == key || api[key] == true)
                    .count()
            };
            hidden.0 += count(&mut hits.iter().copied(), "source");
            hidden.1 += count(&mut truth.iter(), "source");
            dangerous.0 += count(&mut hits.iter().copied(), "danger");
            dangerous.1 += count(&mut truth.iter(), "danger");
        }
        // No screen of the copies calls the hidden ones, and a scan must not send the
        // dangerous ones. The two missed are a script tag and an encoded path.
        assert_eq!((hidden, dangerous), ((17, 19), (21, 21)));
    }

    #[test]
    fn lists_url_constants_only() {
        let found = scan();
        let names: Vec<&str> = found.constants.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["API_BASE", "GRAPHQL_URL", "LIVE_WS_URL"]);
        assert_eq!(found.constants[0].line, 2);
    }

    #[test]
    fn finds_websocket_urls() {
        let sockets = scan().sockets;
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].url, "ws://127.0.0.1:8120/ws/live");
    }

    #[test]
    fn reports_a_query_parameter_only_a_comment_names() {
        let params = scan().comment_params;
        // `category=` is in code too, so only `debug=1` is comment-only.
        assert_eq!(params.len(), 1, "{params:?}");
        assert_eq!(params[0].param, "debug=1");
        assert_eq!(params[0].path.as_deref(), Some("/api/users"));
        assert_eq!(params[0].line, 2);
    }

    #[test]
    fn a_url_inside_a_string_is_not_a_comment() {
        let src = Source::new("", "a('http://x/y'); // c");
        assert!(!src.commented(5));
        assert!(src.commented(17));
    }

    #[test]
    fn inline_scripts_skip_external_and_empty_blocks() {
        let html = "<html>\n<script>\nconst A = 1;\n</script>\n<script src=\"/a.js\"></script>\n<SCRIPT type=\"module\">x()</SCRIPT>\n<script> </script>";
        let found = inline_scripts(html);
        assert_eq!(found, [(2, "\nconst A = 1;\n"), (6, "x()")]);
    }

    #[test]
    fn inline_scripts_skip_json_and_templates() {
        let html = "<script type=\"application/ld+json\">{\"a\":1}</script>\n\
                    <script type='application/json' id=__NEXT_DATA__>{}</script>\n\
                    <script type=\"text/template\"><b></b></script>\n\
                    <script type=\"text/javascript\">y()</script>";
        assert_eq!(inline_scripts(html), [(4, "y()")]);
    }
}
