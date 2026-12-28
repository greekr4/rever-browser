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

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use regex::Regex;

mod chunks;
mod clients;
mod declared;
mod files;
mod joined;
mod markup;
mod operations;
mod pages;
mod sisters;
mod tables;
mod worded;
mod wrapped;

pub use clients::client_calls;
pub use declared::{Templates, declared_routes};
pub use files::{Pieces, opened_files, pieces_not_loaded};
pub use joined::joined_calls;
pub use markup::markup_calls;
pub use operations::named_operations;
pub use pages::Pages;
pub use sisters::{method_of, sister_calls};
pub use tables::{pair_calls, table_calls};
pub use worded::worded_calls;
pub use wrapped::{SeenCall, WrappedCalls, completed, hole_of, placed, wrapped_calls};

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
    /// 1-based line in that script, 0 when an answer of the site declares it.
    pub line: usize,
    /// Every mention is inside a comment: code that was commented out.
    pub commented: bool,
    /// The scan saw this call in traffic, or with [`UNKNOWN_METHOD`] a call of its path.
    /// Set by the caller, which holds the traffic.
    pub seen: bool,
    /// No page loaded that script: the scan fetched it itself. Set by the caller.
    pub unloaded: bool,
    /// The byte of that script where it stands, for a call that was read in a script.
    pub at: Option<usize>,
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
    /// Addresses that are none by themselves ([`WrappedCalls::written`]).
    pub written: Vec<String>,
    /// What only the scripts name of the operations of an address that takes many, each with
    /// its whole address and its name behind a space ([`named_operations`]).
    pub operations: Vec<SourceEndpoint>,
    /// The addresses of the site's own pages: no call goes there.
    pub pages: Pages,
    /// What the markup of the pages names, each with its whole address ([`markup_calls`]).
    pub markup: Vec<SourceEndpoint>,
}

impl SourceFindings {
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
            && self.constants.is_empty()
            && self.sockets.is_empty()
            && self.comment_params.is_empty()
            && self.secrets.is_empty()
            && self.markup.is_empty()
            && self.operations.is_empty()
    }
}

/// Stands for a part of a path that the script computes.
pub const ID: &str = "{id}";
/// The method of a call whose script does not say it, e.g. `fetch(url, options)`.
pub const UNKNOWN_METHOD: &str = "?";
/// Stands for a helper's own argument in the URL it asks for.
const HOLE: &str = "\0";

/// How much of one call is read.
const SPAN: usize = 4096;
/// A longer text is no URL: a picture in base64 also starts with `/`.
const MAX_URL: usize = 2048;
/// The most helpers of a pass and values of one name.
const MAX_NAMES: usize = 200;
/// What one pass may read, in bytes. The app gives it 16 MiB at most, and 16 MiB of real
/// libraries take up to half of this. A script written to be slow is read again and
/// again: it ends the pass, which then has what it found so far.
const STEPS: usize = 400_000_000;
/// How long one pass may take, for the work that the steps do not count. Real pages need
/// about a tenth of it.
const TIME: Duration = Duration::from_secs(2);

thread_local! {
    /// What is left for the pass of this thread, and when it ends at the latest.
    static LEFT: Cell<usize> = const { Cell::new(STEPS) };
    static END: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Gives this thread's walk a full budget and no clock, for a caller that reads a text once.
pub(crate) fn refill() {
    LEFT.set(STEPS);
    END.set(None);
}

/// Gives this thread's walk `steps` and `time`.
fn budget(steps: usize, time: Duration) {
    LEFT.set(steps);
    END.set(Some(Instant::now() + time));
}

/// Takes `steps` from the pass. False when it has none left.
fn spend(steps: usize) -> bool {
    let had = LEFT.get();
    let mut left = had.saturating_sub(steps);
    // The clock is read once in a million steps.
    if left >> 20 != had >> 20 && END.get().is_some_and(|end| Instant::now() >= end) {
        left = 0;
    }
    LEFT.set(left);
    left > 0
}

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
    /// Before the parameters of a function, its name: `function api` or `api = async`.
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
    url_start: re(r#"['"`](?:/[^/\s]|https?:|\$\{[\w$.]+\}/)"#),
    given: re(&format!(
        r"(?:(?:\b(?:const|let|var)\s|,)\s*(?P<name>{IDENT})\s*=|(?P<key>{IDENT})\s*:)\s*$"
    )),
    owner: re(&format!(r"(?P<name>{IDENT})\s*=\s*$")),
    socket: re(r#"['"`](?P<url>wss?://[^'"`\s]+)['"`]"#),
    function: re(&format!(
        r"(?:\bfunction\s+(?P<declared>{IDENT})|(?P<name>{IDENT})\s*=\s*(?:async\b\s*)?(?:function\b)?)\s*$"
    )),
    method_entry: re(&format!(
        r#"(?s)^['"]?method['"]?\s*(?:$|:\s*(?:(?:[^?]*\?\s*['"`](?P<then>(?i:{VERBS}))['"`]\s*:\s*)?['"`](?P<verb>(?i:{VERBS}))['"`]$)?)"#
    )),
    method_set: re(r"\.method\s*=[^=]|(?:^|[^.\w$])method\s*(?:[:,}]|=[^=])"),
    query: re(r"\?|\)$|(?i:query|params|search|qs)$"),
    path_name: re(r"(?i:path|url|uri|endpoint|route)$"),
    named_path: re(r"^(?:https?://[^/?#{]+(?::\{id\})?)?/(?:\{id\}|[/.@~$-])*\w"),
    comment_param: re(r"[?&](?P<name>[A-Za-z_][\w-]*)=(?P<value>[\w.-]*)"),
    comment_path: re(r"/[A-Za-z0-9_][\w./-]*"),
});

pub(crate) fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | 0x80..)
}

/// The word that `text` ends with, white space after it left out.
pub(crate) fn last_word(text: &str) -> &str {
    let text = text.trim_end();
    let word = text.bytes().rev().take_while(|c| is_word(*c)).count();
    &text[text.len() - word..]
}

/// Where the string or the regex literal that opens at `at` ends. None when its line
/// ends first, or a regex is too long to be one.
fn literal_end(text: &[u8], at: usize) -> Option<usize> {
    literal_within(text, at, SPAN / 8)
}

/// [`literal_end`] for a regex of up to `longest` bytes.
pub(crate) fn literal_within(text: &[u8], at: usize, longest: usize) -> Option<usize> {
    let regex = text[at] == b'/';
    let (mut class, mut i) = (false, at + 1);
    let end = loop {
        match text.get(i) {
            None | Some(b'\n') => break None,
            Some(_) if regex && i - at > longest => break None,
            // A line that ends in a backslash goes on, also one that ends in CR LF.
            Some(b'\\') => i += 1 + usize::from(text[i + 1..].starts_with(b"\r\n")),
            Some(b'[') if regex => class = true,
            Some(b']') => class = false,
            Some(c) if *c == text[at] && !class => break Some(i + 1),
            _ => {}
        }
        i += 1;
    };
    spend(i - at);
    end
}

/// Where the template literal that opens at `at` ends, the code and the templates inside
/// its `${}` included.
pub(crate) fn template_end(text: &[u8], at: usize) -> usize {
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
    spend(i - at);
    i.min(text.len())
}

/// Where the text of a template that goes on at `i` ends, and whether a `${` ends it.
pub(crate) fn template_text(text: &[u8], mut i: usize) -> (usize, bool) {
    while let Some(c) = text.get(i) {
        i += 1;
        match c {
            b'\\' => i += 1,
            b'`' => return (i, false),
            b'$' if text.get(i) == Some(&b'{') => return (i + 1, true),
            _ => {}
        }
    }
    (text.len(), false)
}

/// Walks JavaScript token by token, white space left out: a comment, a string, a template,
/// a regex, a word or one other byte. Linear and without recursion, since a captured
/// script is untrusted input.
pub(crate) struct Tokens<'a> {
    text: &'a str,
    pub(crate) at: usize,
    /// The last token can end a value, so a `/` after it divides.
    pub(crate) value: bool,
}

impl<'a> Tokens<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        let (at, value) = (0, false);
        Self { text, at, value }
    }
}

impl Iterator for Tokens<'_> {
    /// The first byte and where the token stands. A comment's first byte is `#`.
    type Item = (u8, Range<usize>);

    fn next(&mut self) -> Option<Self::Item> {
        let (bytes, from) = (self.text.as_bytes(), self.at);
        let start = bytes.len() - bytes[from..].trim_ascii_start().len();
        let comment = match bytes[start..] {
            [b'/', b'/', ..] => "\n",
            [b'/', b'*', ..] => "*/",
            _ => "",
        };
        if !comment.is_empty() {
            let end = self.text[start + 2..].find(comment);
            self.at = end.map_or(bytes.len(), |end| start + 2 + end + comment.len());
            return spend(self.at - from).then_some((b'#', start..self.at));
        }
        self.at = match *bytes.get(start)? {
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
        // A token costs more than its bytes.
        spend(self.at - from + 8).then_some((bytes[start], start..self.at))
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `{}`, with the `()` before it: `for (const a of b) {}`.
    Code,
    /// A function with its parameters.
    Function,
    /// `()` or `[]` of an expression. A name in it belongs to the block around it.
    Group,
    /// `{}` or `[]` that is given a value: `const { get } = api`.
    Pattern,
}

struct Block<'a> {
    kind: Kind,
    range: Range<usize>,
    /// The first word in the brackets: the first parameter of a function.
    param: Option<&'a str>,
    /// Where the code of a function starts, after its parameters.
    code: usize,
    /// The block around it.
    parent: usize,
}

/// One captured script: its URL and its text.
struct Source<'a> {
    url: &'a str,
    body: &'a str,
    /// Per byte of `body`: inside a comment.
    comment: Vec<bool>,
    /// The offset of every `\n` of `body`, so a line costs a search, not a count.
    newlines: Vec<usize>,
    /// In the order of their start. The first one is the whole script.
    blocks: Vec<Block<'a>>,
    /// What [`Self::bound`] found, for [`Scope::means`].
    names: RefCell<Names<'a>>,
}

/// The calls that a reader finds in the scripts: each once, at most so many, and none that stands
/// in a comment.
struct Rows<'a> {
    rows: Vec<SourceEndpoint>,
    most: usize,
    /// The script of the last one. A script is only read as code when a call was found in it.
    source: Option<Source<'a>>,
}

impl<'a> Rows<'a> {
    fn new(most: usize) -> Self {
        Self {
            rows: Vec::new(),
            most,
            source: None,
        }
    }

    /// Whether the address `url` is there, with any method.
    fn has(&self, url: &str) -> bool {
        self.rows.iter().any(|row| row.url == url)
    }

    /// The call `method` `url`, which the script at `address` with the text `body` names at the byte
    /// `at`.
    fn add(&mut self, method: &str, url: String, (address, body): (&'a str, &'a str), at: usize) {
        let twice = |row: &SourceEndpoint| row.method == method && row.url == url;
        if self.rows.len() >= self.most || self.rows.iter().any(twice) {
            return;
        }
        // Several scripts of one page have its address.
        let other = |source: &Source| !std::ptr::eq(source.body, body);
        if self.source.as_ref().is_none_or(other) {
            self.source = Some(Source::new(address, body));
        }
        if self
            .source
            .as_ref()
            .is_some_and(|source| source.commented(at))
        {
            return;
        }
        self.rows.push(SourceEndpoint {
            method: method.to_owned(),
            url,
            script: address.to_owned(),
            line: body[..at].matches('\n').count() + 1,
            at: Some(at),
            ..SourceEndpoint::default()
        });
    }
}

/// For a block and a name in it, the blocks that give the name a meaning of its own, each
/// with the file of an import.
type Names<'a> = HashMap<(usize, String), HashMap<usize, Option<&'a str>>>;

impl<'a> Source<'a> {
    fn new(url: &'a str, body: &'a str) -> Self {
        let mut src = Self {
            url,
            body,
            comment: vec![false; body.len()],
            newlines: body.match_indices('\n').map(|(at, _)| at).collect(),
            blocks: Vec::new(),
            names: RefCell::default(),
        };
        // The brackets that are open, each with its block. `=` is the code after a `=>`
        // that has no `{}`, a backtick the code in a template.
        let mut open = vec![(b'{', src.add(Kind::Code, 0, 0))];
        let mut tokens = Tokens::new(body);
        // The token before, and the block whose code comes next.
        let (mut last, mut head) = (0..0, None);
        loop {
            let value = tokens.value;
            let Some((token, at)) = tokens.next() else {
                return src;
            };
            if token == b'#' {
                src.comment[at].fill(true);
                continue;
            }
            // A line that starts with a word is a new statement.
            let ends = matches!(token, b',' | b';' | b')' | b']' | b'}')
                || (value && is_word(token) && body[last.end..at.start].contains('\n'));
            // `}` also closes what a misread token left open.
            while let Some(&(bracket, block)) = open.last()
                && (ends && bracket == b'=' || token == b'}' && matches!(bracket, b'(' | b'['))
            {
                src.blocks[block].range.end = at.start;
                open.pop();
            }
            let (bracket, around) = open.last().copied().unwrap_or_default();
            if body.as_bytes()[at.start..].starts_with(b"=>") {
                head = head.or_else(|| {
                    let block = src.add(Kind::Function, last.start, around);
                    src.blocks[block].param = Some(&body[last.clone()]);
                    Some(block)
                });
                tokens.at = at.end + 1;
                continue;
            }
            if is_word(token) && body.as_bytes()[last.start] == b'(' {
                src.blocks[around].param = Some(&body[at.clone()]);
            }
            let block = head.take();
            let around = block.unwrap_or(around);
            if let Some(block) = block {
                if src.blocks[block].kind == Kind::Function {
                    src.blocks[block].code = at.start;
                }
                if token != b'{' {
                    open.push((b'=', block));
                }
            }
            match (token, bracket) {
                (b'{', _) => {
                    let block = block.unwrap_or_else(|| src.add(Kind::Code, at.start, around));
                    open.push((token, block));
                }
                (b'(' | b'[', _) => open.push((token, src.add(Kind::Group, at.start, around))),
                (b'`', _) | (b'}', b'`') => {
                    let (end, code) = template_text(body.as_bytes(), at.start + 1);
                    (tokens.at, tokens.value) = (end, !code);
                    match (token, code) {
                        (b'`', true) => open.push((token, around)),
                        (b'}', false) => drop(open.pop()),
                        _ => {}
                    }
                }
                (b')', b'(') | (b']', b'[') | (b'}', b'{') if open.len() > 1 => {
                    open.pop();
                    head = src.close(around, at.end);
                }
                _ => {}
            }
            last = at.start..tokens.at;
        }
    }

    fn add(&mut self, kind: Kind, start: usize, parent: usize) -> usize {
        // It takes memory, too: 56 bytes and what a growing list leaves behind.
        spend(160);
        self.blocks.push(Block {
            kind,
            range: start..self.body.len(),
            param: None,
            code: start,
            parent,
        });
        self.blocks.len() - 1
    }

    /// Ends a block at its closing bracket. Gives it back when its code comes next.
    fn close(&mut self, at: usize, end: usize) -> Option<usize> {
        let (body, last) = (self.body, at + 1 == self.blocks.len());
        let block = &mut self.blocks[at];
        block.range.end = end;
        let next = body[end..].trim_start();
        let start = block.range.start;
        match body.as_bytes()[start] {
            b'(' if block.kind == Kind::Group
                && (next.starts_with('{') || next.starts_with("=>")) =>
            {
                block.kind = match last_word(&body[..start]) {
                    "if" | "for" | "while" | "switch" | "with" | "await" => Kind::Code,
                    _ => Kind::Function,
                };
                return Some(at);
            }
            // `x[path] = value` sets one entry of `x`.
            b'[' if given(next)
                && (body[..start].ends_with([')', ']'])
                    || !matches!(last_word(&body[..start]), "" | "const" | "let" | "var")) => {}
            b'{' | b'[' if given(next) || next.starts_with("of ") || imported(next).is_some() => {
                block.kind = Kind::Pattern;
            }
            _ => {}
        }
        if last && block.kind == Kind::Group {
            // Nothing asks for it.
            self.blocks.pop();
        }
        None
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

    /// The text right before `at`.
    fn before(&self, at: usize) -> &'a str {
        &self.body[self.body.floor_char_boundary(at.saturating_sub(SPAN / 16))..at]
    }

    /// The blocks around `at`, the innermost first.
    fn around(&self, at: usize) -> impl Iterator<Item = usize> {
        let last = self.blocks.partition_point(|b| b.range.start <= at) - 1;
        let parent = |&b: &usize| (b > 0 && spend(1)).then(|| self.blocks[b].parent);
        std::iter::successors(Some(last), parent)
            .filter(move |&b| self.blocks[b].range.contains(&at))
    }

    /// The block that a name at `at` is declared in.
    fn block(&self, at: usize) -> usize {
        let scope = |&b: &usize| matches!(self.blocks[b].kind, Kind::Code | Kind::Function);
        self.around(at).find(scope).unwrap_or(0)
    }

    /// The first parameter, when `block` is a function that has one.
    fn param(&self, block: usize) -> Option<&'a str> {
        let block = &self.blocks[block];
        block.param.filter(|_| block.kind == Kind::Function)
    }

    /// The name of the function `block`, and where it stands.
    fn name(&self, block: usize) -> Option<(usize, &'a str)> {
        let start = self.blocks[block].range.start;
        let before = self.before(start);
        let caps = PATTERNS.function.captures(before)?;
        let name = caps.name("declared").or(caps.name("name"))?;
        Some((start - before.len() + name.start(), name.as_str()))
    }

    /// The blocks where `part` gives `name` a meaning of its own: a declaration, a
    /// parameter, or an assignment, which is true. An import comes with its file name.
    fn bound(&self, name: &str, part: Range<usize>) -> Vec<(usize, bool, Option<&'a str>)> {
        spend(part.len());
        let meaning = |(at, _): (usize, &str)| {
            let at = part.start + at;
            let (before, after) = (&self.body[..at], &self.body[at + name.len()..]);
            // A longer word, `x.name`, and `?name=` in a URL.
            let longer = |c: &u8| is_word(*c) || matches!(c, b'?' | b'&');
            if before.as_bytes().last().is_some_and(longer)
                || after.as_bytes().first().is_some_and(|c| is_word(*c))
                || (before.ends_with('.') && !before.ends_with("..."))
                || self.commented(at)
                || !spend(64)
            {
                return None;
            }
            let next = after.trim_start();
            let declared = matches!(
                last_word(before),
                "const" | "let" | "var" | "function" | "class" | "import"
            );
            let set = given(next);
            let mut list = at..at + name.len();
            if !declared && !set && !next.starts_with("=>") {
                // A parameter, or a name in `{ get } = api`.
                if !next.starts_with([',', ')', '}', ']']) {
                    return None;
                }
                let own =
                    |&b: &usize| at < self.blocks[b].code || self.blocks[b].kind == Kind::Pattern;
                list = self.blocks[self.around(at).find(own)?].range.clone();
            }
            let block = self.block(list.start);
            let set = set && !declared && at >= self.blocks[block].code;
            Some((block, set, imported(&self.body[list.end..])))
        };
        let text = &self.body[part.clone()];
        text.match_indices(name).filter_map(meaning).collect()
    }

    /// See [`Uses::find`].
    fn uses(&self, name: Range<usize>) -> Vec<usize> {
        /// Bytes on each side of the name.
        const NEAR: usize = 20_000;
        let (body, at) = (self.body, name.start);
        let part = body.floor_char_boundary(at.saturating_sub(NEAR))
            ..body.floor_char_boundary(body.len().min(name.end + NEAR));
        let name = &body[name];
        let own = || {
            let bound = self.bound(name, part.clone());
            let declares = |b: &usize| bound.iter().any(|(block, set, _)| block == b && !set);
            self.around(at).find(declares)
        };
        let function = |b: &usize| self.blocks[*b].kind == Kind::Function;
        let before = body[..at].trim_end();
        let block = match last_word(before) {
            "let" | "const" => Some(self.block(at)),
            // The next one of a list that can begin with any of the three.
            _ if before.ends_with(',') => Some(self.block(at)),
            "var" => None,
            _ => own(),
        };
        let block = block.or_else(|| self.around(at).find(function));
        let scope = Scope {
            script: 0,
            block: block.unwrap_or(0),
        };
        let means = |use_at: &usize| {
            let (before, after) = (&body[..*use_at], &body[use_at + name.len()..]);
            !before
                .as_bytes()
                .last()
                .is_some_and(|c| *c == b'.' || is_word(*c))
                && !after.as_bytes().first().is_some_and(|c| is_word(*c))
                && scope.means(name, (0, *use_at), std::slice::from_ref(self), |_| false)
        };
        let all = body[part.clone()].match_indices(name);
        all.map(|(use_at, _)| part.start + use_at)
            .filter(means)
            .collect()
    }
}

/// `text` goes on with `=`, not with `==` or `=>`.
fn given(text: &str) -> bool {
    text.starts_with('=') && !text.starts_with("==") && !text.starts_with("=>")
}

/// The file name in `from './client.js'` at the start of `text`.
fn imported(text: &str) -> Option<&str> {
    let next = text.trim_start();
    spend(text.len() - next.len());
    let from = next.strip_prefix("from")?.trim_start();
    let quoted = from.starts_with(['\'', '"']);
    let end = quoted.then(|| literal_end(from.as_bytes(), 0))??;
    Some(file_name(unquote(&from[..end])))
}

fn file_name(url: &str) -> &str {
    let path = url.split(['?', '#']).next().unwrap_or_default();
    &path[path.rfind('/').map_or(0, |at| at + 1)..]
}

/// Where a name is known: one block of one script.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Scope {
    script: usize,
    block: usize,
}

impl Scope {
    /// Whether `script` can mean `name` of this scope. Scripts share the top level, but the
    /// short names of minified code mean another thing in each.
    fn reaches(&self, name: &str, script: usize) -> bool {
        self.script == script || self.block == 0 && name.len() > 2
    }

    /// Whether `name` of this scope is the one meant at `at` of `script`: no block between
    /// gives it a meaning of its own, and in another script no block at all does. `same` is
    /// whether an import from that file means it, too.
    fn means(
        &self,
        name: &str,
        (script, at): (usize, usize),
        sources: &[Source],
        same: impl Fn(&str) -> bool,
    ) -> bool {
        let src = &sources[script];
        let own = (self.script == script).then_some(self.block);
        if !self.reaches(name, script)
            || own.is_some_and(|own| !src.blocks[own].range.contains(&at))
        {
            return false;
        }
        spend(SPAN / 64);
        let inner = || src.around(at).take_while(|b| Some(*b) != own);
        let Some(outer) = inner().last() else {
            return true;
        };
        // `API.orders` is known where `API` is.
        let name = name.split('.').next().unwrap_or(name);
        let mut names = src.names.borrow_mut();
        let bound = names.entry((outer, name.to_owned())).or_insert_with(|| {
            spend(SPAN / 16);
            let all = src.bound(name, src.blocks[outer].range.clone());
            all.into_iter().map(|(b, _, file)| (b, file)).collect()
        });
        let other = |file: &Option<&str>| !file.is_some_and(&same);
        !inner().any(|b| bound.get(&b).is_some_and(other))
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
            for at in PATTERNS
                .url_start
                .find_iter(src.body)
                .map(|url| url.start())
            {
                if !spend(SPAN / 8) {
                    return constants;
                }
                let Some(caps) = PATTERNS.given.captures(src.before(at)) else {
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
                    let start = src.blocks[block].range.start;
                    let Some(owner) = PATTERNS.owner.captures(src.before(start)) else {
                        continue;
                    };
                    name = format!("{}.{}", &owner["name"], key.as_str());
                    block = src.block(start.saturating_sub(1));
                }
                let start = |name: &str| constants.get(name, script, at, sources);
                let url = url_of(&src.body[at..end], None, start);
                let known = constants.0.entry(name).or_default();
                if let Some(url) = url
                    && !src.commented(at)
                    && known.len() < MAX_NAMES
                {
                    known.push((Scope { script, block }, url));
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
        let size = |scope: &Scope| sources[scope.script].blocks[scope.block].range.len();
        known
            .filter(|(scope, _)| scope.means(name, (script, at), sources, |_| true))
            .min_by_key(|(scope, _)| (scope.script != script, size(scope)))
            .map(|(_, url)| url.clone())
    }
}

/// Where the names of one script are used, for a caller with a walk of its own: looking them
/// up takes nothing from the steps of that walk.
pub(crate) struct Uses<'a> {
    body: &'a str,
    source: Option<Source<'a>>,
    constants: Option<Constants>,
    left: usize,
}

impl<'a> Uses<'a> {
    pub(crate) fn of(body: &'a str) -> Self {
        Self {
            body,
            source: None,
            constants: None,
            left: STEPS / 4,
        }
    }

    /// Whether `name` is a constant at `at` that holds an address.
    pub(crate) fn is_an_address(&mut self, name: &str, at: usize) -> bool {
        let kept = LEFT.replace(self.left);
        let source = self
            .source
            .get_or_insert_with(|| Source::new("", self.body));
        let sources = std::slice::from_ref(source);
        let constants = self
            .constants
            .get_or_insert_with(|| Constants::new(sources));
        let found = constants.get(name, 0, at, sources).is_some();
        self.left = LEFT.replace(kept);
        found && self.left > 0
    }

    /// The places near `name` that mean the variable it is, where a value is given to it.
    /// None when the steps are used up: then nothing is certain.
    pub(crate) fn find(&mut self, name: Range<usize>) -> Vec<usize> {
        let kept = LEFT.replace(self.left);
        let source = self
            .source
            .get_or_insert_with(|| Source::new("", self.body));
        let found = source.uses(name);
        self.left = LEFT.replace(kept);
        if self.left == 0 { Vec::new() } else { found }
    }
}

/// The constants of `scripts` that are the start of addresses: `BASE = '/shop/ajax/'`.
pub(crate) struct Bases<'a> {
    sources: Vec<Source<'a>>,
    constants: Constants,
}

impl<'a> Bases<'a> {
    pub(crate) fn new(scripts: &[(&'a str, &'a str)]) -> Self {
        refill();
        let sources: Vec<Source> = scripts
            .iter()
            .map(|&(url, body)| Source::new(url, body))
            .collect();
        let constants = Constants::new(&sources);
        Self { sources, constants }
    }

    /// The base that `name` means at `at` of the script number `script`.
    pub(crate) fn get(&self, name: &str, (script, at): (usize, usize)) -> Option<String> {
        let value = self.constants.get(name, script, at, &self.sources);
        value.filter(|value| value.ends_with('/'))
    }

    /// The bases that the script number `script` names itself, each with its value.
    pub(crate) fn of(&self, script: usize) -> impl Iterator<Item = (&str, &str)> {
        let all = self.constants.0.iter();
        all.flat_map(|(name, known)| known.iter().map(move |(scope, value)| (name, scope, value)))
            .filter(move |(_, scope, value)| scope.script == script && value.ends_with('/'))
            .map(|(name, _, value)| (name.as_str(), value.as_str()))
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

/// The parts of `'/a/' + b`, `'/a/'.concat(b)` and `` `/a/${b}` ``, in order. Other code
/// behind a literal, like `.replace(`, is an empty part.
fn pieces(expr: &str) -> Vec<Piece<'_>> {
    let mut out = Vec::new();
    for term in split_top(expr, b'+') {
        let end = match term.as_bytes().first() {
            Some(b'`') => Some(template_end(term.as_bytes(), 0)),
            Some(b'\'' | b'"') => literal_end(term.as_bytes(), 0),
            _ => None,
        };
        let Some((literal, mut after)) = end.map(|end| term.split_at(end)) else {
            out.push(Piece::Code(term));
            continue;
        };
        let mut rest = unquote(literal);
        while literal.starts_with('`')
            && let Some((text, code)) = rest.split_once("${")
        {
            let end = top(code, b"");
            out.extend([Piece::Text(text), piece(code[..end].trim())]);
            rest = code.get(end + 1..).unwrap_or_default();
        }
        out.push(Piece::Text(rest));
        while let Some(args) = after.trim_start().strip_prefix(".concat(") {
            out.extend(split_top(args, b',').into_iter().map(piece));
            after = args.get(top(args, b"") + 1..).unwrap_or_default();
        }
        if !after.is_empty() {
            out.push(Piece::Code(""));
        }
    }
    out.retain(|piece| *piece != Piece::Text(""));
    out
}

/// The URL that `expr` builds, or None when its start is not known. The code that is
/// `param` reads [`HOLE`], other code in the path [`ID`]. A computed query is left out, and
/// a path that the script spells out ends where its code cannot be read. `constant` gives
/// the URL a name stands for.
fn url_of(
    expr: &str,
    param: Option<&str>,
    constant: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let (mut url, mut spelled) = (String::new(), false);
    for (i, part) in pieces(expr).into_iter().enumerate() {
        if url.len() > MAX_URL {
            return None;
        }
        let code = match part {
            Piece::Text(text) => {
                url.push_str(text);
                spelled |= text.contains(char::is_alphanumeric);
                continue;
            }
            Piece::Code(code) => code,
        };
        let segment = url.ends_with(|c: char| !c.is_alphanumeric() && !matches!(c, '}' | '\0'));
        // `${BASE}/${path}`: the path is not known here.
        let path = Some(code) != param && PATTERNS.path_name.is_match(code);
        if url.contains('?') {
            continue;
        } else if Some(code) == param && !segment {
            url.push_str(HOLE);
        } else if i == 0 {
            url = constant(code)?;
        } else if segment && !path && !code.is_empty() {
            url.push_str(ID);
        } else if spelled || !path && PATTERNS.query.is_match(code) {
            // `/api/users${query({ page })}`: the path ends here.
            break;
        } else {
            return None;
        }
    }
    // A call holds the URL and a row does, too.
    (!url.is_empty() && url.len() <= MAX_URL && spend(4 * url.len())).then_some(url)
}

/// `form` with `url` in its [`HOLE`]s. None when that is too long for a URL.
fn fill(form: &str, url: &str) -> Option<String> {
    let len = form.len() + form.matches(HOLE).count() * url.len();
    (len <= MAX_URL && spend(4 * len)).then(|| form.replace(HOLE, url))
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
                at: Some(call.at),
                commented,
                ..SourceEndpoint::default()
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

/// Every call of `fetch` and of the functions that wrap it. Apart from them, what those
/// functions spell out themselves: `/api` for `fetch('/api' + path)`.
fn helper_calls(sources: &[Source], constants: &Constants) -> (Vec<Call>, Vec<Call>) {
    let mut helpers = vec![Helper {
        name: "fetch",
        scope: None,
        form: HOLE.to_owned(),
        methods: vec!["GET".to_owned()],
        open: true,
    }];
    let (mut calls, mut spelled): (Vec<Call>, Vec<Call>) = Default::default();
    let (mut next, mut direct, mut changed) = (0, usize::MAX, false);
    'pass: while let Some(helper) = helpers.get(next).cloned() {
        let name = helper.name;
        // `api(`, not `x.api(`. `fetch` is also `window.fetch(`.
        let before = if helper.scope.is_some() {
            r"(?:^|[^.\w$])"
        } else {
            r"\b"
        };
        let call = re(&format!(r"{before}{}\(", regex::escape(name)));
        for (script, src) in sources.iter().enumerate() {
            if helper
                .scope
                .is_some_and(|scope| !scope.reaches(name, script))
            {
                continue;
            }
            // The pattern is made and the script is searched.
            if !spend(SPAN + src.body.len() / 8) {
                break 'pass;
            }
            for at in call.find_iter(src.body).map(|call| call.end()) {
                let start = at - 1 - name.len();
                spend(SPAN / 16);
                // A comment names only what main always read there: `fetch` itself.
                let commented = src.commented(start);
                let other = |scope: Scope| {
                    let home = file_name(sources[scope.script].url);
                    commented || !scope.means(name, (script, start), sources, |file| file == home)
                };
                if helper.scope.is_some_and(other) || last_word(src.before(start)) == "function" {
                    continue;
                }
                let args = split_top(span(&src.body[at..]), b',');
                let constant = |name: &str| constants.get(name, script, start, sources);
                // The innermost function whose first parameter is the path wraps this call,
                // when the call is live code and stands behind the parameters.
                let mut plain = None;
                let live = |f: &usize| !commented && src.blocks[*f].code <= start;
                let wrapper = src.around(start).filter(live).find_map(|f| {
                    let param = src.param(f)?;
                    let form = url_of(args[0], Some(param), constant)?;
                    if !form.contains(HOLE) {
                        plain.get_or_insert(form);
                        return None;
                    }
                    Some((f, src.name(f), param, form))
                });
                let inside = wrapper
                    .as_ref()
                    .map_or("", |(f, ..)| &src.body[src.blocks[*f].range.start..start]);
                let options = if helper.open { &args[1..] } else { &[] };
                let (named, open) = named_methods(options, inside);
                let end = at + top(span(&src.body[at..]), b"");
                let sets = open
                    && PATTERNS
                        .method_set
                        .is_match(&src.body[start - inside.len()..end]);
                // What a call holds takes memory, too.
                if !spend(inside.len() + SPAN / 8) {
                    break 'pass;
                }
                let methods = match named {
                    Some(methods) => methods,
                    // The function can set one itself in the options it hands on.
                    None if sets => Vec::new(),
                    None => helper.methods.clone(),
                };
                let Some((f, Some((name_at, name)), param, form)) = wrapper else {
                    // The argument of a function without a name is not known.
                    let known = !wrapper.is_some_and(|(.., form)| form.starts_with(HOLE));
                    let url = plain.or_else(|| url_of(args[0], None, constant));
                    if let Some(url) = url.and_then(|url| fill(&helper.form, &url))
                        && known
                    {
                        calls.push(Call {
                            script,
                            at: start,
                            methods,
                            url,
                        });
                    }
                    continue;
                };
                if helper.scope.is_none()
                    && let Some(url) = url_of(args[0], None, constant)
                {
                    let methods = methods.clone();
                    spelled.push(Call {
                        script,
                        at: start,
                        methods,
                        url,
                    });
                }
                let block = src.block(name_at);
                let scope = Some(Scope { script, block });
                let same = |h: &&mut Helper| h.name == name && h.scope == scope;
                if let Some(known) = helpers.iter_mut().find(same) {
                    // It asks in two ways, so neither method is certain.
                    let unclear = !known.methods.is_empty() && known.methods != methods;
                    changed |= unclear || (open && !known.open);
                    known.open |= open;
                    if unclear {
                        known.methods.clear();
                    }
                    continue;
                }
                // The path it is given is the path it asks for.
                let code = src.blocks[f].code..start;
                let other = |(block, set, _): (usize, bool, Option<&str>)| {
                    set || src.around(start).any(|b| b == block)
                };
                if helpers.len() < MAX_NAMES
                    && !src.bound(param, code).into_iter().any(other)
                    && let Some(form) = fill(&helper.form, &form)
                {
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
        next += 1;
        if next == 1 {
            direct = calls.len();
        }
        if next == helpers.len() && std::mem::take(&mut changed) {
            // The calls of a helper that changed, and of those that ask through it, are
            // read again.
            (next, direct) = (0, usize::MAX);
            (calls, spelled) = Default::default();
        }
    }
    if !spend(0) {
        // A helper that changed was not read again, so the methods of the calls that ask
        // through one are not certain.
        for call in calls.iter_mut().skip(direct) {
            call.methods.clear();
        }
    }
    (calls, spelled)
}

/// The static pass over `scripts`, each `(url, body)`. Secrets are left to the
/// caller, which also sees request headers.
pub fn scan_sources(scripts: &[(&str, &str)]) -> SourceFindings {
    scan_within(scripts, STEPS, TIME)
}

fn scan_within(scripts: &[(&str, &str)], steps: usize, time: Duration) -> SourceFindings {
    let p = &*PATTERNS;
    budget(steps, time);
    // A script that the pass did not read to its end is left out.
    let sources: Vec<Source> = scripts
        .iter()
        .map(|&(url, body)| Source::new(url, body))
        .take_while(|_| spend(0))
        .collect();
    let mut found = SourceFindings::default();

    let mut named = HashSet::new();
    for src in &sources {
        for caps in p.constant.captures_iter(src.body) {
            let whole = caps.get(0).expect("group 0");
            let value = unquote(&caps["lit"]);
            if !spend(SPAN / 8) {
                break;
            }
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
    let (mut calls, spelled) = helper_calls(&sources, &constants);
    for (script, src) in sources.iter().enumerate() {
        for pattern in [&p.verb_call, &p.xhr, &p.descriptor, &p.descriptor_rev] {
            for caps in pattern.captures_iter(src.body) {
                let whole = caps.get(0).expect("group 0");
                let args = || split_top(span(&src.body[whole.end()..]), b',')[0];
                let url = caps.name("lit").map_or_else(args, |lit| lit.as_str());
                let constant = |name: &str| constants.get(name, script, whole.start(), &sources);
                let url = url_of(url, None, constant);
                if !spend(SPAN / 8) {
                    break;
                }
                calls.extend(url.map(|url| Call {
                    script,
                    at: whole.start(),
                    methods: vec![caps["verb"].to_uppercase()],
                    url,
                }));
            }
        }
    }
    // A function none of whose calls could be read still names the start of its URL.
    for call in spelled {
        if spend(calls.len()) && !calls.iter().any(|c| c.url.starts_with(&call.url)) {
            calls.push(call);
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
                let at = caps.get(0).expect("group 0").start();
                if !seen.insert(name.to_owned())
                    || !spend(code.len() / 8 + at)
                    || code.contains(&format!("{name}="))
                {
                    continue;
                }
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
    fn a_helper_can_read_its_path_first() {
        for code in [
            "if (!path) { throw new Error('no path'); } return fetch(path);",
            "if (path == null || path === '') return; log(path); return fetch(path);",
            "const known = paths.some((path) => path.id); return known && fetch(path);",
        ] {
            let script = format!("function api(path) {{ {code} }} api('/users');");
            assert_eq!(rows(&script), ["GET /users"], "{code}");
        }
    }

    #[test]
    fn the_name_of_the_parameter_says_nothing() {
        for name in ["path", "id", "e"] {
            let script =
                format!("const B = '/v1'; const go = ({name}) => fetch(`${{B}}/${{{name}}}`);");
            assert_eq!(rows(&script), ["GET /v1/{id}"], "{name}");
        }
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
    fn a_path_that_is_spelled_out_ends_where_its_code_cannot_be_read() {
        let cases: [(&str, &[&str]); 15] = [
            ("fetch('/api/orders' + n)", &["GET /api/orders"]),
            ("fetch(`/api/orders${n}`)", &["GET /api/orders"]),
            (
                "http.put('/api/orders/' + id + n)",
                &["PUT /api/orders/{id}"],
            ),
            ("xhr.open('GET', '/api/' + path)", &["GET /api/"]),
            (
                "const B = '/api'; fetch(B + '/orders' + n)",
                &["GET /api/orders"],
            ),
            (
                "const B = '/'; fetch(B + 'api/orders')",
                &["GET /api/orders"],
            ),
            (
                "fetch('/api/users/:id'.replace(':id', id))",
                &["GET /api/users/:id"],
            ),
            ("fetch('/api/users/'.concat(id))", &["GET /api/users/{id}"]),
            ("fetch(`http://h:${port}/api`)", &["GET http://h:{id}/api"]),
            (
                "axios.get(\"/api/users/\".concat(id, \"/posts/\").concat(post, \".json\"))",
                &["GET /api/users/{id}/posts/{id}.json"],
            ),
            (
                "const B = '/v1'; const go = (p) => fetch(\"\".concat(B, \"/a\").concat(p)); go('/b')",
                &["GET /v1/a/b"],
            ),
            (
                "async function h(e, t) { const n = t ? '?' + t : ''; return (await fetch('/a' + n)).json() }",
                &["GET /a"],
            ),
            // A function says it when none of its calls can be read.
            (
                "function users(query) { return fetch('/api/users' + query) } users(build(f))",
                &["GET /api/users"],
            ),
            (
                "const go = (path) => fetch('/api' + path); go('/users'); go(list[0])",
                &["GET /api/users"],
            ),
            (
                "const go = (path) => { path = sign(path); return fetch('/api' + path) }; go('/users')",
                &["GET /api"],
            ),
        ];
        for (script, expect) in cases {
            assert_eq!(rows(script), expect, "{script}");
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
function open(path) {
  // fetch(path).then(render);
  location.href = path;
}
open('/account');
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
            // The path is changed before it is asked for, or it is another one.
            "const api = (path) => { path = sign(path); return fetch(path); }; api('/users');",
            "function api(path) { if (!root(path)) { path = '/v1' + path; } return fetch(path); } api('/users');",
            "const api = (path) => all.map((n, path) => fetch(path)); api('/users');",
            "const api = (path) => all.map((path) => fetch(path)); api('/users');",
            // `function o(e)` is no call of `o`.
            "function page(e) { function o(e) { return fetch(e) } show(e); o(url) } page('/account');",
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
        for call in [
            "items.map(post => post('/a'));",
            "items.map(function (post) { post('/a'); });",
            "items.map(({ post }) => post('/a'));",
            "items.map(([id, post = page], n = max(1, 2)) => { if (id) post('/a'); });",
            "for (const { post } of routers) { post('/a'); }",
            "try { run(); } catch (post) { post('/a'); }",
            "const nav = html`<ul>${items.map((post) => post('/a'))}</ul>`;",
            &format!(
                "function routes(app, post) {{ {} post('/a'); }}",
                "go(1);".repeat(1_000)
            ),
        ] {
            // Behind it, the name is the helper again.
            let script = format!("{API}\n{call}\npost('/b');");
            assert_eq!(rows(&script), ["POST /b"], "{call}");
        }
        // A name of a module is the helper only when it is imported from its script.
        assert!(both("import { post } from './router.js'; post('/a');").is_empty());
        for import in [
            "import { get, post } from './api.js';",
            "import post from \"/api.js?v=2\";",
        ] {
            assert_eq!(
                both(&format!("{import} post('/a');")),
                ["POST /a"],
                "{import}"
            );
        }
        // A helper of one function, and the short names of minified scripts.
        assert!(rows("function a() { const go = (p) => fetch(p); } go('/a');").is_empty());
        let short = [("/1.js", "const a=e=>fetch(e);"), ("/2.js", "a('/x')")];
        assert!(rows_of(&short).is_empty());
    }

    #[test]
    fn a_constant_is_known_only_where_its_name_means_it() {
        for call in [
            "function w(t) { const n = t.href; return fetch(n) }",
            "function w(t, n) { return fetch(n + '/users') }",
            "list.map(({ n }) => fetch(`${n}/users`))",
            "function w(API) { return fetch(API.orders) }",
        ] {
            let script = format!(
                "(() => {{ const i = 1, n = '/api', API = {{ orders: '/api/orders' }}; {call} }})()"
            );
            assert_eq!(rows(&script), Vec::<String>::new(), "{call}");
        }
        let inner = "const n = '/api'; function w(t) { const n = '/v1'; if (t) fetch(n + '/a') } fetch(n + '/b')";
        assert_eq!(rows(inner), ["GET /v1/a", "GET /api/b"]);
        // Another script's constant, imported or global, and one of its own.
        let both = |app: &str| rows_of(&[("/api.js", "const API = '/api';"), ("/app.js", app)]);
        assert_eq!(both("fetch(API + '/a')"), ["GET /api/a"]);
        assert_eq!(
            both("import { API } from './index.js'; fetch(API + '/a')"),
            ["GET /api/a"]
        );
        assert!(both("const API = config.api; fetch(API + '/a')").is_empty());
    }

    #[test]
    fn a_helper_can_keep_its_answers_by_path() {
        let script = "const cache = {}; function api(path) {
            if (cache[path]) return cache[path];
            return cache[path] = fetch('/v1' + path);
        } api('/users');";
        assert_eq!(rows(script), ["GET /v1/users"]);
        // A pattern still gives its names a meaning, also without a space.
        let script = "const o=(e)=>fetch(e);function w(t){const[o,n]=t;o('/a')}o('/b')";
        assert_eq!(rows(script), ["GET /b"]);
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
        // Each is read again from every start, up to the end of the script.
        let mut scripts = [
            "'\\",
            ",a=`/x${",
            "a=(e)=>fetch(e),a('/x'),(/[`${",
            "api=(p)=>fetch(p);api(",
        ]
        .map(|unit| unit.repeat(400_000 / unit.len()))
        .to_vec();
        // Every call asks for the parameters around it: a long one, and very many.
        let long = "a".repeat(400_000);
        scripts.push(format!("({long})=>{{{}}}", "fetch();".repeat(50_000)));
        let many = "()=>".repeat(20_000);
        scripts.push(format!("{many}{}0;", "fetch()+".repeat(2_000)));
        for script in scripts {
            let start = Instant::now();
            let found = scan_within(&[("/a.js", &script)], 20_000_000, TIME);
            let name = &script[..20];
            assert!(found.endpoints.len() < 10, "{name}");
            assert!(start.elapsed().as_secs() < 10, "{name}");
        }
    }

    #[test]
    fn a_pass_ends_when_its_time_is_over() {
        let script = "fetch('/a');".repeat(100_000);
        let found = |time| {
            scan_within(&[("/a.js", &script)], STEPS, time)
                .endpoints
                .len()
        };
        assert_eq!((found(Duration::ZERO), found(TIME * 60)), (0, 1));
    }

    #[test]
    fn the_urls_a_pass_holds_take_from_its_budget() {
        let calls: String = (0..20_000).map(|i| format!("www('{i}');")).collect();
        let base = "x".repeat(2_000);
        let script = format!("const abc = '/{base}'; function www(p) {{ fetch(abc + p) }}{calls}");
        let found = scan_within(&[("/a.js", &script)], 20_000_000, TIME * 60).endpoints;
        assert!((100..2_500).contains(&found.len()), "{}", found.len());
    }

    #[test]
    fn a_call_in_the_parameters_of_its_function_makes_no_helper() {
        for script in [
            "function w(p = fetch(p)) {} w('/a');",
            "const w = (p, r = fetch(p)) => r; w('/a');",
            "const w = (p, r = (q) => fetch(p)) => r; w('/a');",
        ] {
            assert_eq!(rows(script), Vec::<String>::new(), "{script}");
        }
        assert_eq!(
            rows("function w(p, q = fetch('/b')) {} w('/a');"),
            ["GET /b"]
        );
    }

    #[test]
    fn a_url_that_helpers_multiply_is_left_out() {
        // 500 times longer with every helper. Three of them give gigabytes.
        let twice = |name: &str, inner: &str| {
            format!(
                "function {name}(p) {{ return {inner}(p{}); }}\n",
                "+p".repeat(500)
            )
        };
        let script = twice("one", "fetch") + &twice("two", "one") + "two('/a'); fetch('/b');";
        assert_eq!(rows(&script), ["GET /b"]);
        let long = format!(
            "const A = '/{}'; fetch(A); fetch('/b');",
            "a".repeat(100_000)
        );
        assert_eq!(rows(&long), ["GET /b"]);
    }

    #[test]
    fn a_pass_that_ends_early_names_nothing_wrong() {
        let script = "
const API = '/v1'; // fetch('/old')
const go = (p) => api(p); go('/a');
const api = (p, b) => b ? send(`${API}${p}`) : fetch(API + p);
const send = (p) => fetch(p, { method: 'POST' });
function page(go) { go('/page'); }
fetch('/b', { method: 'PUT' }); send('/c'); http.delete(`${API}/d/${id}`);
";
        let all = rows(script);
        assert_eq!(all.len(), 5, "{all:?}");
        let mut sizes = HashSet::new();
        for steps in (0..150_000).step_by(997) {
            let found = scan_within(&[("/app.js", script)], steps, TIME).endpoints;
            sizes.insert(found.len());
            for e in found {
                // At worst it says that it does not know the method.
                let known = |row: &String| {
                    let (method, url) = row.split_once(' ').unwrap();
                    url == e.url && (method == e.method || e.method == UNKNOWN_METHOD)
                };
                assert!(all.iter().any(known), "{} {} at {steps}", e.method, e.url);
            }
        }
        assert!(sizes.len() > 3, "{sizes:?}");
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
            ("video", 20, 24, 0),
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
            // A `{name}` of the truth is `{id}`, or `{id}.txt` beside its ending. `exact`
            // is false for a row that spells one out, like `captions/en`.
            let same = |e: &SourceEndpoint, api: &serde_json::Value, exact: bool| {
                let path = e.url.split('?').next().unwrap();
                let parts =
                    |path: &str| -> Vec<String> { path.split('/').map(str::to_owned).collect() };
                let (ours, theirs) = (parts(path), parts(api["path"].as_str().unwrap()));
                e.method == api["method"]
                    && ours.len() == theirs.len()
                    && ours.iter().zip(&theirs).all(|(our, their)| {
                        let ending = their.split_once('}').map(|(_, ending)| ending);
                        let computed = our.contains(ID) || !exact;
                        our == their || computed && ending.is_some_and(|end| our.ends_with(end))
                    })
            };
            let hits: Vec<_> = truth
                .iter()
                .filter(|api| found.iter().any(|e| same(e, api, true)))
                .collect();
            let no_api = found
                .iter()
                .filter(|e| !truth.iter().any(|api| same(e, api, false)));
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
