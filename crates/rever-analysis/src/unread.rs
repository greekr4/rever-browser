//! What the static pass ([`crate::source_scan`]) could not read. A script can spell a path
//! in a way the pass gives up on: a method of a class, a table of routes, a client made
//! by a factory. The path still stands there as text. This finds every such text that no
//! call the pass read and no captured call has, with the code around it, so that a model
//! can say which call it belongs to.
//!
//! The server can write the state of the signed in user into any script, into the page or
//! into a file of its own. So the model never gets a script's values: [`without_values`].
//!
//! Untrusted text is walked once: nothing is run and nothing recurses.

use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::Range;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use regex::{Captures, Regex};
use rever_core::secret_scan::{PII_PATTERNS, SECRET_PATTERNS, mask_url_secrets};

use crate::endpoint_template::template_path;
use crate::source_scan::{
    Bases, Tokens, Uses, is_word, last_word, literal_within, refill, template_end, template_text,
};

/// Bytes of code kept on each side of a path.
const AROUND: usize = 300;
/// Bytes of one piece at most. Paths that stand close together share a piece.
const PIECE: usize = 3_000;
/// A longer text is no path.
const MAX_PATH: usize = 200;

/// A string on one line or a template, of a script that [`without_values`] wrote: it has
/// no comment and no regular expression whose quotes could be read as a string.
static LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\]|\\[\s\S])*`"#)
        .expect("constant pattern")
});

/// A piece of a script that spells at least one unknown path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unread {
    /// The URL of the script.
    pub script: String,
    /// 1-based line of the first unknown path.
    pub line: usize,
    pub code: String,
    /// For each unknown path the code around it, as a part of [`Self::code`], and the line
    /// that names the base it is joined with.
    pub around: Vec<(Range<usize>, String)>,
}

impl Unread {
    /// Whether each path of the piece stands in the same code in one of the pieces `read`,
    /// and with its base. The other paths of a script become known one after the other, so
    /// its pieces get shorter or start somewhere else.
    pub fn was_read<'a>(&self, read: impl Iterator<Item = &'a str> + Clone) -> bool {
        self.around.iter().all(|(code, base)| {
            let code = &self.code[code.clone()];
            read.clone()
                .any(|read| read.contains(code) && read.contains(base.as_str()))
        })
    }
}

/// The scripts of a scan as a reader gets them: [`without_values`] and [`without_secrets`].
/// Each reading of a site goes over all of its scripts, and most of them were there before.
#[derive(Debug)]
pub struct Masked {
    /// By the content, since a page can bring one script under many names.
    texts: Mutex<HashMap<Print, Arc<str>>>,
    /// The bytes it keeps at most.
    most: usize,
}

/// Its length, two hashes and whether it was cut stand for the content of a script.
type Print = (usize, u64, u64, bool);

/// What [`Masked`] keeps: as much as one reading gets.
const KEPT: usize = 16 * 1024 * 1024;

impl Default for Masked {
    fn default() -> Self {
        Self {
            texts: Mutex::default(),
            most: KEPT,
        }
    }
}

impl Masked {
    /// The texts of `scripts`, each a body and whether it was cut. What no script of this
    /// reading has is forgotten.
    fn read(&self, scripts: &[(&str, bool)]) -> Vec<Arc<str>> {
        let hash = |seed: u8, body: &str| {
            let mut hasher = DefaultHasher::new();
            (seed, body).hash(&mut hasher);
            hasher.finish()
        };
        let mut texts = self.texts.lock().unwrap_or_else(PoisonError::into_inner);
        let before = std::mem::take(&mut *texts);
        let mut bytes = 0;
        let read = scripts.iter().map(|&(body, cut)| {
            let print = (body.len(), hash(0, body), hash(1, body), cut);
            if let Some(text) = texts.get(&print) {
                return text.clone();
            }
            let text = before
                .get(&print)
                .cloned()
                .unwrap_or_else(|| without_secrets(&masked(body, cut)).into());
            if bytes + text.len() <= self.most {
                bytes += text.len();
                texts.insert(print, text.clone());
            }
            text
        });
        read.collect()
    }
}

/// The pieces of `scripts`, each `(url, body)`, that spell an address none of `known` is,
/// [`without_values`] and [`without_secrets`]. A body is as the server sent it: a mask that
/// ran before could have taken a bracket or a quote with it. `known` are the addresses the
/// static pass read and the ones in traffic. A text joined with a base, a constant like
/// `BASE = '/shop/ajax/'`, is an address too, and its piece begins with that base. `cut` are
/// the URLs of the scripts whose body was cut at a limit, and `masked` keeps the texts for
/// the next reading.
pub fn unread(
    scripts: &[(&str, &str)],
    known: &[&str],
    cut: &[&str],
    masked: &Masked,
) -> Vec<Unread> {
    let known: Vec<String> = known.iter().map(|known| pattern(known)).collect();
    let bodies: Vec<(&str, bool)> = scripts
        .iter()
        .map(|(url, script)| (*script, cut.contains(url)))
        .collect();
    let texts = masked.read(&bodies);
    let read: Vec<(&str, &str)> = scripts
        .iter()
        .zip(&texts)
        .map(|((url, _), text)| (*url, &**text))
        .collect();
    let bases = Bases::new(&read);
    let mut out: Vec<Unread> = Vec::new();
    for (script, (url, body)) in read.into_iter().enumerate() {
        // What becomes of these stands where they are joined.
        let joined: HashSet<&str> = bases
            .of(script)
            .filter(|(name, _)| is_joined(body, name))
            .map(|(_, value)| value)
            .collect();
        // The code around each path of the piece, and the base it needs.
        let mut around: Vec<(Range<usize>, String)> = Vec::new();
        // The piece being grown: where it starts and ends, and its first path.
        let mut piece: Option<(usize, usize, usize)> = None;
        let mut close = |piece: Option<(usize, usize, usize)>,
                         around: &mut Vec<(Range<usize>, String)>| {
            let Some((from, to, at)) = piece else { return };
            let from = boundary(body, from);
            let code = &body[from..boundary(body, to)];
            // The bases that stand outside of it go before it.
            let mut head = String::new();
            for (_, base) in around.iter() {
                if !base.is_empty() && !code.contains(base.as_str()) && !head.contains(base) {
                    head.push_str(base);
                    head.push('\n');
                }
            }
            let part = |at: usize| boundary(body, at) - from + head.len();
            for (path, _) in around.iter_mut() {
                *path = part(path.start)..part(path.end);
            }
            out.push(Unread {
                script: url.to_owned(),
                line: body[..at].bytes().filter(|b| *b == b'\n').count() + 1,
                code: head + code,
                around: std::mem::take(around),
            });
        };
        for literal in LITERAL.find_iter(body) {
            let text = &body[literal.start() + 1..literal.end() - 1];
            if joined.contains(text) {
                continue;
            }
            let base = joined_base(&body[..literal.start()], text, |name| {
                bases.get(name, (script, literal.start()))
            });
            let address = match &base {
                Some((_, value, rest)) => format!("{value}{rest}"),
                None if fixed_path(text).is_some() => text.to_owned(),
                None => continue,
            };
            let address = pattern(&address);
            if known.iter().any(|known| is_known(known, &address)) {
                continue;
            }
            let from = literal.start().saturating_sub(AROUND);
            let to = (literal.end() + AROUND).min(body.len());
            let near = piece.filter(|(start, end, _)| from <= *end && to - start <= PIECE);
            piece = match near {
                Some((start, _, at)) => Some((start, to, at)),
                None => {
                    close(piece, &mut around);
                    Some((from, to, literal.start()))
                }
            };
            let base = base.map(|(name, value, _)| format!("{name} = '{value}';"));
            around.push((from..to, base.unwrap_or_default()));
        }
        close(piece, &mut around);
    }
    out
}

/// The base that the string `text` is joined with, its name and its value, and what `text`
/// adds: `BASE + 'list.php'`, where `before` ends in `BASE +`, or `${BASE}list.php`. `base`
/// gives the value a name has there. `None` for a text without anything of an address in it.
fn joined_base<'a>(
    before: &'a str,
    text: &'a str,
    base: impl Fn(&str) -> Option<String>,
) -> Option<(&'a str, String, &'a str)> {
    let (name, rest) = match text.strip_prefix("${") {
        Some(text) => text.split_once('}')?,
        None => (before.trim_end().strip_suffix('+')?, text),
    };
    let path = rest.split(['?', '#']).next().unwrap_or_default();
    let named = path.starts_with(|c: char| c.is_ascii_alphabetic()) && path.chars().all(in_path);
    let name = full_name(name);
    let value = named.then(|| base(name))??;
    Some((name, value, rest))
}

/// The name that `text` ends with, `API.base` in full: `base` is another one. The `.base` of
/// `one().base` is no name of a constant.
fn full_name(text: &str) -> &str {
    let text = text.trim_end();
    let name = text.bytes().rev().take_while(|c| is_word(*c) || *c == b'.');
    &text[text.len() - name.count()..]
}

/// Whether a text is joined with the constant `name` anywhere in `body`.
fn is_joined(body: &str, name: &str) -> bool {
    body.match_indices(name).any(|(at, _)| {
        let rest = body[at + name.len()..].trim_start();
        full_name(&body[..at + name.len()]) == name
            && (rest.starts_with('+') && !rest.starts_with("++")
                || rest.starts_with('}') && body[..at].ends_with("${"))
    })
}

/// The path of `address` with each part that a script or a scan fills in as `{}`:
/// `/orders/{}` of `${base}/orders/${id}?all=1`, of `/orders/:id` and of `/orders/{id}`.
fn pattern(address: &str) -> String {
    static HOLE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\$?\{[^{}]*\}|:[A-Za-z_]\w*").expect("constant pattern"));
    let address = match address.split_once("://") {
        Some((_, rest)) => &rest[rest.find('/').unwrap_or(rest.len())..],
        None => address,
    };
    // A script and the traffic say the same one, also with a key in it. Two names are two.
    let address = without_parts(address, |part| is_key(part) && !is_mostly_words(part));
    let path = HOLE.replace_all(&address, "{}");
    // A hole that goes on after a `?` of its code: `/orders${a ? b : c}`.
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let path = path.split("${").next().unwrap_or_default();
    // A template that starts with its base, and one that ends in its query.
    let path = path.strip_prefix("{}").unwrap_or(path);
    match path.strip_suffix("{}") {
        Some(rest) if !rest.is_empty() && !rest.ends_with('/') => rest.to_owned(),
        _ => path.to_owned(),
    }
}

/// Whether the address `known` is the one that a script spells as `path`, both a
/// [`pattern`]. The script can leave out what stands before it, a base, and an id that it
/// adds. The start of a longer address is another one: `/shop/ajax/` of
/// `/shop/ajax/list.php`.
fn is_known(known: &str, path: &str) -> bool {
    known.match_indices(path).any(|(at, _)| {
        let begins = path.starts_with('/') || at == 0 || known[..at].ends_with('/');
        let rest = &known[at + path.len()..];
        begins && (rest.is_empty() || rest == "/" || path.ends_with('/') && rest.starts_with("{}"))
    })
}

/// What stands around the place [`without_values`] is at.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Open {
    /// `()`. After the one of an `if` or a loop a `/` opens a regular expression. `asks`:
    /// the name that is called or an argument so far looks like a request.
    Round {
        condition: bool,
        asks: bool,
    },
    Square,
    Curly,
    /// The code in the `${}` of a template that spells a path or not, before or in its
    /// query.
    Template {
        path: bool,
        query: bool,
    },
}

/// `script` without its values. Paths, methods, the names of an object's fields and the
/// names in the code stay, and so do plain words [`in_a_path`]. An id in a path is `:id`,
/// any other string is `...`, a long number is `0`, and comments and regular expressions
/// lose their text. A string that can be a value or a path is a value ([`a_value`]). Every
/// line keeps its number.
///
/// A line that JavaScript cannot have (a quote without its end, a bracket that closes
/// another one) says that a quote before it was misread. What looks like code there can be
/// the text of a string, so of that line [`only_paths`] are kept.
pub fn without_values(script: &str) -> String {
    masked(script, false)
}

/// [`without_values`]. A script that was `cut` can end in a string: that one has no end and
/// says nothing about the code before it.
fn masked(script: &str, cut: bool) -> String {
    refill();
    let bytes = script.as_bytes();
    let mut out = String::with_capacity(script.len());
    let mut open: Vec<Open> = Vec::new();
    let mut tokens = Tokens::new(script);
    let mut uses = Uses::of(script);
    // How far `script` is written, the last token that is no comment, and whether that is
    // the word before a condition.
    let (mut end, mut last, mut keyword) = (0, 0..0, false);
    let more = |text: &str| "\n".repeat(text.matches('\n').count());
    loop {
        let start = bytes.len() - bytes[tokens.at..].trim_ascii_start().len();
        out.push_str(&script[end..start]);
        let Some(&first) = bytes.get(start) else {
            return out;
        };
        let template = match (first, open.last()) {
            (b'`', _) => {
                let place = |end| place(script, &last, end, open.last(), &mut uses);
                Some((opens_a_path(script, start, place), false))
            }
            (b'}', Some(&Open::Template { path, query })) => {
                open.pop();
                Some((path, query))
            }
            _ => None,
        };
        if let Some((path, mut query)) = template {
            let (to, code) = template_text(bytes, start + 1);
            let text = script.get(start + 1..to - if code { 2 } else { 1 });
            let ends = code || bytes[to - 1] == b'`';
            let Some(text) = text.filter(|_| ends) else {
                out.push_str(&only_paths(&script[start..]));
                return out;
            };
            out.push(char::from(first));
            match path_part(text, &mut query).filter(|_| path) {
                Some(part) => out.push_str(&part),
                None if text.is_empty() => {}
                None => out.push_str(&format!("...{}", more(text))),
            }
            if code {
                out.push_str("${");
                open.push(Open::Template { path, query });
            } else {
                out.push('`');
            }
            (tokens.at, tokens.value) = (to, !code);
            (end, last) = (to, start..to);
            continue;
        }
        let comment = bytes[start..].starts_with(b"//") || bytes[start..].starts_with(b"/*");
        let regex = first == b'/' && !comment && !tokens.value;
        let fits = if regex || matches!(first, b'\'' | b'"') {
            match literal_within(bytes, start, bytes.len()) {
                None if cut && !script[start..].contains('\n') => return out,
                None => false,
                Some(to) => {
                    let text = &script[start + 1..to - 1];
                    let names_a_field = open.last() == Some(&Open::Curly)
                        && matches!(bytes[last.start], b'{' | b',')
                        && script[to..].trim_start().starts_with(':')
                        && text.len() <= 40
                        && !text.contains(char::is_whitespace);
                    let shown = match text {
                        "" => String::new(),
                        _ if regex => "...".to_owned(),
                        // Its field can be the key or the name of a user.
                        _ if names_a_field && !a_value(text, Place::default) => {
                            without_key_parts(text)
                        }
                        _ if a_value(text, || place(script, &last, to, open.last(), &mut uses)) => {
                            "...".to_owned()
                        }
                        _ if in_a_path(script, &last, start..to, open.last(), &mut uses) => {
                            without_key_parts(text)
                        }
                        _ if bytes[last.start] == b'+' && is_server_file(text) => {
                            path_part(text, &mut false).unwrap_or_else(|| "...".to_owned())
                        }
                        _ => method_or_path(text).unwrap_or_else(|| "...".to_owned()),
                    };
                    let quote = char::from(first);
                    out.push_str(&format!("{quote}{shown}{quote}{}", more(text)));
                    if let Some(Open::Round { asks, .. }) = open.last_mut() {
                        *asks = *asks || is_method(text);
                    }
                    (tokens.at, tokens.value) = (to, true);
                    (end, last) = (to, start..to);
                    true
                }
            }
        } else {
            let after_dot = bytes[last.clone()] == *b".";
            let Some((_, at)) = tokens.next() else {
                return out;
            };
            let text = &script[at.clone()];
            end = at.end;
            if comment {
                out.push_str(&more(text));
                continue;
            }
            let mut close = |fits: fn(&Open) -> bool| match open.last() {
                Some(around) if !fits(around) => Err(()),
                _ => Ok(open.pop()),
            };
            let fits = match first {
                b')' => close(|around| matches!(around, Open::Round { .. })).map(|closed| {
                    tokens.value = !matches!(
                        closed,
                        Some(Open::Round {
                            condition: true,
                            ..
                        })
                    );
                }),
                b']' => close(|around| *around == Open::Square).map(|_| ()),
                // A regular expression can follow a block, and nothing divides an object.
                b'}' => close(|around| *around == Open::Curly).map(|_| tokens.value = false),
                b'(' => {
                    open.push(Open::Round {
                        condition: keyword,
                        asks: looks_like_a_request(&script[last.clone()]),
                    });
                    Ok(())
                }
                b'[' => {
                    open.push(Open::Square);
                    Ok(())
                }
                b'{' => {
                    open.push(Open::Curly);
                    Ok(())
                }
                // `i++ / 2` divides.
                b'+' | b'-' if last.end == at.start && bytes[last.clone()] == [first] => {
                    tokens.value = true;
                    Ok(())
                }
                _ => Ok(()),
            };
            let word = is_word(first);
            if let Some(Open::Round { asks, .. }) = open.last_mut() {
                *asks = *asks || word && looks_like_a_request(text);
            }
            // `a.in / 2` divides too, and `of` is a name but in the head of a loop.
            let head = matches!(
                open.last(),
                Some(Open::Round {
                    condition: true,
                    ..
                })
            );
            tokens.value |= word && (after_dot || text == "of" && !head);
            keyword = !after_dot && matches!(text, "if" | "while" | "for" | "with");
            if fits.is_ok() {
                let long = word && first.is_ascii_digit() && text.len() >= 4;
                out.push_str(if long { "0" } else { text });
            }
            last = at;
            fits.is_ok()
        };
        if !fits {
            out.truncate(out.rfind('\n').map_or(0, |at| at + 1));
            let line = script[..start].rfind('\n').map_or(0, |at| at + 1);
            if open.iter().any(|it| matches!(it, Open::Template { .. })) {
                // The rest can be the text of the template.
                out.push_str(&only_paths(&script[line..]));
                return out;
            }
            open.clear();
            let next = script[start..].find('\n').map(|at| start + at);
            let next = next.unwrap_or(script.len());
            out.push_str(&only_paths(&script[line..next]));
            (tokens.at, tokens.value, end, last) = (next, false, next, start..start);
        }
    }
}

/// The strings of `text` that spell a path from the root of a site, each line in its place.
/// This needs no walk: such a string is kept wherever it stands.
fn only_paths(text: &str) -> String {
    static PATH: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"["'`](/[^\s"'`]+)["'`]"#).expect("constant pattern"));
    let lines = text.split('\n').map(|line| {
        PATH.captures_iter(line)
            .filter_map(|found| method_or_path(&found[1]))
            .map(|path| format!("'{path}'"))
            .collect::<Vec<_>>()
            .join(" ")
    });
    lines.collect::<Vec<_>>().join("\n")
}

/// `text`, a script [`without_values`], without the keys and the personal data that stand in
/// what is left: a part of a path, the name of a field, a text that is no script. What only
/// an assignment gives away has no value anymore, and its pattern would take code.
fn without_secrets(text: &str) -> String {
    SECRET_PATTERNS
        .iter()
        .chain(PII_PATTERNS.iter())
        .filter(|it| !matches!(it.kind, "generic-secret-assignment" | "oauth-token-field"))
        .fold(text.to_owned(), |text, it| {
            it.re.replace_all(&text, ":id").into_owned()
        })
}

/// Whether `text`, a string or the start of a template, has a slash and can be a value as
/// well as an address: `Kim/Lee`, `aGVsbG9/KimLeeKey`. An address begins at the root or with
/// a scheme, or it is plain words or the file of a server. Other words are one only in their
/// [`place`]. What a request is sent to is one whatever its letters are, unless it begins
/// with a key: [`path_part`] masks the keys in it.
fn a_value(text: &str, place: impl FnOnce() -> Place) -> bool {
    static VERSION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^v\d{1,2}$").expect("constant pattern"));
    let path = text.split(['?', '#']).next().unwrap_or_default();
    let Some((folders, file)) = path.rsplit_once('/') else {
        return false;
    };
    if path.starts_with('/') || path.contains("://") {
        return false;
    }
    let small = |part: &str| !part.starts_with(|c: char| c.is_ascii_uppercase());
    let plain = |part: &str| {
        // A part that a script fills in: `{id}`, `:id`.
        let hole = part
            .strip_prefix(':')
            .or_else(|| part.strip_prefix('{')?.strip_suffix('}'));
        match hole {
            Some(name) => small(name) && is_worded(name),
            None => is_plain(part) || VERSION.is_match(part),
        }
    };
    let words = |part: &str| plain(part) || is_worded(part);
    let name = file.strip_suffix(".json").unwrap_or(file);
    if folders.split('/').all(plain) && plain(name)
        || folders.split('/').all(words) && is_server_file(file)
    {
        return false;
    }
    let place = place();
    let mut parts = folders.split('/').chain([name]);
    if place.asked {
        return parts
            .next()
            .is_some_and(|first| first.len() >= 6 && !words(first));
    }
    // `board/getList`: the last part is the name of a method.
    let last = path.trim_end_matches('/').rsplit('/').next();
    let method = last.is_some_and(|last| {
        last.starts_with(|c: char| c.is_ascii_lowercase())
            && last.contains(|c: char| c.is_ascii_uppercase())
    });
    let anyhow = place.named || place.given && method;
    !parts.all(|part| words(part) && (anyhow || place.joined && small(part)))
}

/// What says that a string is an address where it stands.
#[derive(Clone, Copy, Default)]
struct Place {
    /// A request is sent to it: `$.get('`.
    asked: bool,
    /// The name before it is one of an address (`url: '`, `BASE + '`, `getUrl('`), or a
    /// variable that goes into a request.
    named: bool,
    /// It is joined or an argument of a request.
    joined: bool,
    /// It is given to a variable that is not named like a value: `u = '`.
    given: bool,
}

/// The [`Place`] between the token `last` and `end` in `script`.
fn place(
    script: &str,
    last: &Range<usize>,
    end: usize,
    around: Option<&Open>,
    uses: &mut Uses,
) -> Place {
    let before = script[..last.start].trim_end();
    let next = script.as_bytes()[end..]
        .iter()
        .find(|c| !c.is_ascii_whitespace());
    let (mut named, joined) = match script.as_bytes()[last.start] {
        b':' | b'(' => (names_an_address(before), false),
        b'+' => (names_an_address(before), true),
        b'=' => match before.strip_suffix('+') {
            Some(name) => (names_an_address(name), true),
            None => (names_an_address(before), false),
        },
        _ => (false, false),
    };
    let variable = variable_before(&script[..last.end]);
    let given = variable
        .clone()
        .is_some_and(|name| !names_a_secret_or_a_person(&script[name]));
    if let Some(name) = variable.filter(|_| given && !named) {
        let length = name.len();
        let sent = |at: usize| {
            let (before, after) = (&script[..at], script[at + length..].trim_start());
            let asks = before.trim_end().strip_suffix('(');
            !after.starts_with(['.', '(', '['])
                && (takes_an_address(before, true) || asks.is_some_and(names_an_address))
        };
        named = names_an_address(&script[name.clone()]) || uses.find(name).into_iter().any(sent);
    }
    let asks = matches!(around, Some(Open::Round { asks: true, .. }));
    Place {
        asked: takes_an_address(&script[..last.end], true),
        named,
        joined: joined || asks || next == Some(&b'+'),
        given,
    }
}

/// Whether a variable of this name holds a value: `sessionId`, `userName`.
fn names_a_secret_or_a_person(name: &str) -> bool {
    const SECRET: [&str; 7] = [
        "cookie", "key", "password", "pwd", "secret", "session", "token",
    ];
    const PERSON: [&str; 9] = [
        "auth", "author", "friend", "id", "name", "nickname", "owner", "user", "username",
    ];
    let words: Vec<String> = words(name).collect();
    let is = |list: &[&str], word: &String| list.contains(&word.as_str());
    words.iter().any(|word| is(&SECRET, word)) || words.last().is_some_and(|word| is(&PERSON, word))
}

/// The variable that is given what stands after `before`: the `u` of `var u = `, of `u += `
/// and of `u = a ? 'one' : `. A field of an object is none.
fn variable_before(before: &str) -> Option<Range<usize>> {
    static GIVEN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?:^|[^\w$.])([A-Za-z_$][\w$]*)\s*\+?=([^=>;,{}][^;,{}]*\?(?:[^;,{}]*:)?)?\s*$",
        )
        .expect("constant pattern")
    });
    let from = boundary(before, before.len().saturating_sub(AROUND));
    let found = GIVEN.captures(&before[from..])?;
    // `u = say(a ? '`: the string goes to `say`.
    let choice = found.get(2).map_or("", |choice| choice.as_str());
    if choice.matches('(').count() != choice.matches(')').count() {
        return None;
    }
    let name = found.get(1)?.range();
    Some(from + name.start..from + name.end)
}

/// Whether what stands after `before` is the address a request is sent to: `$.get(`,
/// `open('GET', `, `send('POST', BASE + ` or `$.ajax({url: `. A `cache.get(` sends none.
/// `slash`: what stands there has one. A database and a window are opened by a word.
fn takes_an_address(before: &str, slash: bool) -> bool {
    const STORES: [&str; 12] = [
        "cache", "cookie", "cookies", "data", "form", "headers", "map", "params", "session",
        "state", "storage", "store",
    ];
    let before = &before[boundary(before, before.len().saturating_sub(AROUND))..];
    // `get(contextPath() + `.
    let before = before.replace("()", "");
    // `"url":` in quotes is a field of data.
    let field = before.trim_end().strip_suffix(':');
    if field.is_some_and(|field| last_word(field) == "url") {
        return true;
    }
    let Some((callee, arguments)) = before.rsplit_once('(') else {
        return false;
    };
    let (method, address) = match arguments.split_once(',') {
        Some((method, address)) => (Some(method.trim()), address),
        None => (None, arguments),
    };
    if arguments.contains([')', '[', '{', '}', ';']) || address.contains(',') {
        return false;
    }
    let name = last_word(callee);
    let owner = callee.trim_end().strip_suffix(name).unwrap_or_default();
    let owner = last_word(owner.trim_end().trim_end_matches(['.', '?']));
    match method {
        // `xhr.open(method, url)`: `window.open(url, 'name')` has a string there.
        Some(method) => {
            let text = method.trim_matches(['"', '\'', '`']);
            let request = !matches!(owner, "" | "window" | "self" | "parent" | "top");
            is_method(text) && text != method
                || slash && request && name == "open" && last_word(method) == method
        }
        None => {
            (looks_like_a_request(name) || slash && matches!(name, "axios" | "getJSON" | "open"))
                && !words(owner).any(|word| STORES.contains(&word.as_str()))
        }
    }
}

/// Whether the name that `text` ends with, in quotes or not, is one of an address.
fn names_an_address(text: &str) -> bool {
    const ADDRESS: [&str; 7] = ["base", "api", "url", "path", "endpoint", "host", "prefix"];
    let name = last_word(text.trim_end().trim_end_matches(['"', '\'']));
    words(name)
        .last()
        .is_some_and(|word| ADDRESS.contains(&word.as_str()))
}

/// Whether `text` is nothing but the plain words of a path.
fn is_plain(text: &str) -> bool {
    text.bytes()
        .all(|c| c.is_ascii_lowercase() || matches!(c, b'-' | b'_' | b'/'))
}

/// Whether `text` is the name of a file that a server runs, with or without a query:
/// `saveItem.php?mode=add`. That is an address and nothing of a user.
fn is_server_file(text: &str) -> bool {
    const ENDINGS: [&str; 8] = ["action", "ashx", "asp", "aspx", "cfm", "do", "jsp", "php"];
    let file = text.split('?').next().unwrap_or_default();
    file.split_once('.').is_some_and(|(name, ending)| {
        let named = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
        !name.is_empty() && name.chars().all(named) && ENDINGS.contains(&ending)
    })
}

/// Whether `string`, which follows the token `last` in `script`, is plain words of a path
/// and stands where code puts one together: joined with an address, in the arguments of a
/// request, or in an array that is joined with `/`. The state of a user stands after a `:`
/// or a `=`, so a word there stays only when the name before the `=` is one of an address.
fn in_a_path(
    script: &str,
    last: &Range<usize>,
    string: Range<usize>,
    around: Option<&Open>,
    uses: &mut Uses,
) -> bool {
    /// A string with a slash at the end of a text, and one at the start of what is joined.
    static BEFORE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"["'`][^\s"'`<>]*/[^\s"'`<>]*["'`]$"#).expect("constant pattern")
    });
    static AFTER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"^\s*\+\s*["'`][/?]"#).expect("constant pattern"));
    let text = &script[string.start + 1..string.end - 1];
    if text.len() > 30 || !is_plain(text) {
        return false;
    }
    // The `/` and the `-` between two parts.
    let glue = !text.contains(|c: char| c.is_ascii_lowercase());
    let near = &script[string.end..boundary(script, script.len().min(string.end + AROUND))];
    let next = near.trim_start().bytes().next();
    let before = script[..last.start].trim_end();
    let before = &before[boundary(before, before.len().saturating_sub(AROUND))..];
    let mut address = |before: &str| {
        let name = full_name(before);
        leads_to_an_address(before) || !name.is_empty() && uses.is_an_address(name, string.start)
    };
    let joined = |around: Option<&Open>| {
        takes_an_address(&script[..last.end], false)
            || AFTER.is_match(near)
            || text.contains('/') && matches!(around, Some(Open::Round { .. }))
    };
    match script.as_bytes()[last.start] {
        b':' => false,
        b'=' => match before.strip_suffix('+') {
            Some(before) => glue || address(before),
            None => names_an_address(before),
        },
        b'+' => glue || joined(around) || BEFORE.is_match(before) || address(before),
        _ if next == Some(b'+') => glue || joined(around),
        b'(' | b'[' | b',' if matches!(next, Some(b',' | b')' | b']')) => match around {
            Some(Open::Round { .. }) if joined(around) => true,
            Some(Open::Round { .. }) => {
                let before = script[..last.end].trim_end();
                let before = &before[boundary(before, before.len().saturating_sub(AROUND))..];
                let (callee, earlier) = before.rsplit_once('(').unwrap_or_default();
                let later = near
                    .split(['(', ')', '[', '{', ';'])
                    .next()
                    .unwrap_or_default();
                let asked = |argument: &str| {
                    let argument = argument.trim();
                    is_method(argument.trim_matches(['"', '\'']))
                        || looks_like_a_request(last_word(argument))
                };
                // Behind its address `post(` has what it sends.
                match looks_like_a_request(last_word(callee)) {
                    true => names_an_address(callee),
                    false => earlier.split(',').chain(later.split(',')).any(asked),
                }
            }
            Some(Open::Square) => {
                let mut depth = 1;
                let end = near.bytes().position(|c| {
                    depth += i32::from(c == b'[') - i32::from(c == b']');
                    depth == 0
                });
                let after = end.map_or("", |end| &near[end + 1..]);
                [".join('/')", ".join(\"/\")", ".join(`/`)"]
                    .iter()
                    .any(|join| after.starts_with(join))
            }
            _ => false,
        },
        _ => false,
    }
}

/// Whether the name that `text` ends with is one that a word is joined with to an address:
/// `BASE`, `this.apiRoot`, `url`.
fn leads_to_an_address(text: &str) -> bool {
    const LEADS: [&str; 10] = [
        "context", "ctx", "dir", "folder", "href", "link", "origin", "root", "server", "uri",
    ];
    let name = last_word(text);
    let constant = |c: u8| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_';
    let last = words(name).last();
    names_an_address(name)
        || name.len() >= 3 && name.bytes().all(constant)
        || last.is_some_and(|word| LEADS.contains(&word.as_str()))
}

/// Whether every word of a name is one of a request or an address: `$http`, `apiUrl`, and not
/// `getUser`.
fn looks_like_a_request(name: &str) -> bool {
    const REQUEST: [&str; 16] = [
        "url", "path", "api", "request", "fetch", "get", "post", "put", "patch", "delete", "ajax",
        "http", "base", "endpoint", "host", "prefix",
    ];
    let mut words = words(name).peekable();
    words.peek().is_some() && words.all(|word| REQUEST.contains(&word.as_str()))
}

/// Whether `text` is the method of a request.
fn is_method(text: &str) -> bool {
    const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
    METHODS
        .iter()
        .any(|method| text.eq_ignore_ascii_case(method))
}

static WORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("[A-Z]?[a-z]+|[A-Z]+").expect("constant pattern"));

/// The words of a name in lower case: `api` and `url` of `apiUrl` and `API_URL`.
fn words(name: &str) -> impl Iterator<Item = String> {
    WORD.find_iter(name)
        .map(|word| word.as_str().to_ascii_lowercase())
}

/// Whether the template that opens at `start` spells a path. `place` gives the [`Place`] of
/// one that ends there.
fn opens_a_path(script: &str, start: usize, place: impl FnOnce(usize) -> Place) -> bool {
    // A longer one is none.
    let window = &script.as_bytes()[..script.len().min(start + MAX_PATH + 2)];
    let end = template_end(window, start);
    let text = script.get(start + 1..end - 1);
    let Some(text) = text.filter(|text| window[end - 1] == b'`' && is_address(text)) else {
        return false;
    };
    // What it begins with goes before the text it is joined with: `${BASE}list`.
    let head = text
        .strip_prefix("${")
        .and_then(|text| text.split_once('}'));
    let (named, rest) = match head {
        Some((name, rest)) => (names_an_address(name), rest),
        None => (false, text),
    };
    let fixed = rest.split("${").next().unwrap_or_default();
    !a_value(fixed, || {
        let place = place(end);
        Place {
            named: named || place.named,
            joined: place.joined || text.contains("${"),
            ..place
        }
    })
}

/// Whether `text` spells a path, also behind the scheme and the host of a site.
fn is_address(text: &str) -> bool {
    match text.split_once("://") {
        Some(("http" | "https" | "ws" | "wss", rest)) => {
            let path = &rest[rest.find('/').unwrap_or(rest.len())..];
            matches!(path, "" | "/") || fixed_path(path).is_some()
        }
        _ => {
            let joined = text
                .strip_prefix("${")
                .and_then(|text| text.split_once('}'));
            fixed_path(text).is_some() || joined.is_some_and(|(_, file)| is_server_file(file))
        }
    }
}

/// The text of a string when it is a method or an address, the values of its query as
/// `...`.
fn method_or_path(text: &str) -> Option<String> {
    if is_method(text) || is_version(text) {
        return Some(text.to_owned());
    }
    path_part(text, &mut false).filter(|_| is_address(text))
}

/// Whether `text` is the version of an API, which stands in its addresses: `v3`, `v2.1`,
/// `2031-01`. It says nothing about anybody.
fn is_version(text: &str) -> bool {
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let numbered = text.strip_prefix('v');
    let numbered = numbered.is_some_and(|rest| rest.len() < 6 && rest.split('.').all(digits));
    let mut dated = text.split('-').map(|part| (part.len(), digits(part)));
    let month = [dated.next(), dated.next(), dated.next()];
    numbered || month == [Some((4, true)), Some((2, true)), None]
}

/// `text`, a part of an address, with each id of its path as `:id` and each value of its
/// query as `...`. `query`: the part stands in the query, and whether the next one does.
/// `None` for what no address holds.
fn path_part(text: &str, query: &mut bool) -> Option<String> {
    if text.contains(char::is_whitespace) {
        return None;
    }
    let goes_on = *query;
    let path = if goes_on {
        0
    } else {
        text.find(['?', '#']).unwrap_or(text.len())
    };
    let (path, rest) = text.split_at(path);
    if !path.chars().all(in_path) {
        return None;
    }
    *query |= !rest.is_empty();
    let pairs: Vec<String> = rest
        .split('&')
        .enumerate()
        .map(|(at, pair)| {
            // The end of a value that began before a `${}`.
            if at == 0 && goes_on && !pair.is_empty() {
                return "...".to_owned();
            }
            let pair_text = pair.trim_start_matches(['?', '#']);
            let mark = &pair[..pair.len() - pair_text.len()];
            match pair_text.split_once('=') {
                Some((name, value)) => {
                    let name = if names_a_value(name) { name } else { "..." };
                    let value = if value.is_empty() { "" } else { "..." };
                    format!("{mark}{name}={value}")
                }
                // `/verify?Zk3aa81bQ`: nothing says that it is a name.
                None if !pair_text.is_empty() => format!("{mark}..."),
                None => mark.to_owned(),
            }
        })
        .collect();
    // A one-time token after a word like `reset`.
    let path = template_path(&mask_url_secrets(path).replace("****", ":id"));
    Some(format!("{}{}", without_key_parts(&path), pairs.join("&")))
}

/// Whether `name` is the name of a parameter and no value itself: `orderId`, and not the
/// `aGVsbG9` of `?aGVsbG9=`.
fn names_a_value(name: &str) -> bool {
    let fits = |c: char| c.is_ascii_alphanumeric() || "-_.:$[]%".contains(c);
    name.chars().all(fits) && (name.len() < 6 || is_worded(name))
}

/// `text`, a path or a name, with `:id` for each part of it that [`is_key`].
fn without_key_parts(text: &str) -> String {
    without_parts(text, is_key)
}

/// `text` with `:id` for each longer part of it that is a key to `is_key`.
fn without_parts(text: &str, is_key: impl Fn(&str) -> bool) -> String {
    static PART: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[A-Za-z0-9_-]{10,}").expect("constant pattern"));
    PART.replace_all(text, |part: &Captures| {
        let part = &part[0];
        if is_key(part) { ":id" } else { part }.to_owned()
    })
    .into_owned()
}

/// Whether the part `text` of a path is a key and no word: `aB3xK9q2LmN8pR4t`,
/// `aB-cD_eF-gH_iJ`, `qwjzkxvbnmpl`.
pub fn is_key(text: &str) -> bool {
    if is_unsaid(text) {
        return true;
    }
    let digits = text.bytes().filter(u8::is_ascii_digit).count();
    let long = text.len() >= 16 && text.bytes().all(|c| c.is_ascii_alphanumeric());
    text.len() >= 10 && !is_worded(text) || long && digits >= 3
}

/// Whether `text` has twelve letters of one case or more that are no words written together:
/// only `a` to `f`, or two pairs of letters that words do not have, `qwjzkxvbnmpl`. No sign
/// of it are five consonants in a row, `batchprocess`, nor a pair where a word can begin with
/// the second letter: the `cj` and the `bq` of `syncjobqueue`.
fn is_unsaid(text: &str) -> bool {
    static ONE_CASE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("[a-z]{12,}|[A-Z]{12,}").expect("constant pattern"));
    // What does not follow a letter in the words of a dictionary, nor in a short name of the
    // trade like `txn`, `grpc`, `jwt` or `kvm`.
    let unheard = |pair: &[u8]| {
        let never: &str = match pair[0] {
            b'b' => "qxz",
            b'c' => "bgjwx",
            b'd' => "qz",
            b'f' => "djkpvxz",
            b'g' => "jkvxz",
            b'h' => "jvxz",
            b'j' => "bcdfghjklmnrtvxyz",
            b'k' => "jqxz",
            b'l' => "jx",
            b'm' => "jkxz",
            b'p' => "jqvz",
            b'q' => "abcdefghijkmopqsvwxyz",
            b's' => "z",
            b't' => "q",
            b'u' => "w",
            b'v' => "bfhjklqstwxz",
            b'w' => "jqvz",
            b'x' => "dgqrxz",
            b'y' => "jqvy",
            b'z' => "bcdfghjkmnpqrstvwx",
            _ => "",
        };
        never.as_bytes().contains(&pair[1])
    };
    let begins_a_word = |rest: &[u8]| match rest {
        [b'q', next, ..] => *next == b'u',
        [_, next, ..] => b"aeiou".contains(next),
        _ => false,
    };
    ONE_CASE.find_iter(text).any(|run| {
        let run = run.as_str().to_ascii_lowercase();
        let run = run.as_bytes();
        let pairs = run.windows(2).enumerate();
        let odd = pairs.filter(|(at, pair)| unheard(pair) && !begins_a_word(&run[at + 1..]));
        run.iter().all(u8::is_ascii_hexdigit) || odd.count() >= 2
    })
}

/// Whether half of `text` or more is words somebody could say: `getMyT1T2List` is one of
/// those, and the `xkqp` of a key is there by chance.
pub(crate) fn is_mostly_words(text: &str) -> bool {
    static UNSAID: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new("(?i)[bcdfghjklmnpqrstvwxz]{4}|^[^aeiouy]+$").expect("constant pattern")
    });
    let words = WORD.find_iter(text).map(|word| word.as_str());
    let said = words.filter(|word| {
        word.len() >= 3
            && word.ends_with(|c: char| c.is_ascii_lowercase())
            && !UNSAID.is_match(word)
    });
    2 * said.map(str::len).sum::<usize>() >= text.len()
}

/// `text` with a `-` for each short name with a capital or a digit inside that stands in it
/// as a word of its own: `getQnAList`, `s3-url-v2`. The `s3` of `k7s3mfqpzr` is a part of a
/// key.
fn without_short_names(text: &str) -> String {
    static NAMES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"QnA|[BOP]2[BCOP]|b2[bc]|p2p|A4|M[Pp][34]|mp[34]|[iI]18[nN]|[lL]10[nN]|",
            r"[aA]11[yY]|[eE]2[eE]|[sS]3|[oO]?[aA]uth2|[xX]509|[vV]\d{1,2}",
        ))
        .expect("constant pattern")
    });
    let gap = |c: Option<char>| c.is_none_or(|c| matches!(c, '-' | '_'));
    let (mut out, mut end) = (String::with_capacity(text.len()), 0);
    for name in NAMES.find_iter(text) {
        let before = text[..name.start()].chars().next_back();
        let after = text[name.end()..].chars().next();
        let capital = name.as_str().starts_with(|c: char| c.is_ascii_uppercase());
        let begins = gap(before) || capital && before.is_some_and(|c| c.is_ascii_lowercase());
        if begins && (gap(after) || after.is_some_and(|c| c.is_ascii_uppercase())) {
            out.push_str(&text[end..name.start()]);
            out.push('-');
            end = name.end();
        }
    }
    out + &text[end..]
}

/// Whether `text` is words as code writes them: `getUserById`, `open-orders2`, `HOME_PAGE`,
/// or a date. A key goes from small to capital letters and to digits more often, and so do
/// a few names ([`without_short_names`]).
fn is_worded(text: &str) -> bool {
    const SHORT: [&str; 14] = [
        "as", "at", "by", "id", "in", "is", "my", "no", "of", "on", "or", "to", "up", "us",
    ];
    static DATE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\d{4}-\d\d-\d\d$").expect("constant pattern"));
    static NUMBER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\d+").expect("constant pattern"));
    if DATE.is_match(text) {
        return true;
    }
    let text = without_short_names(text);
    let has = |kind: fn(&u8) -> bool| text.as_bytes().iter().any(kind);
    let (small, capital) = (has(u8::is_ascii_lowercase), has(u8::is_ascii_uppercase));
    let mixed = capital && (small || has(u8::is_ascii_digit));
    let (mut letters, mut words) = (0, 0);
    for word in WORD.find_iter(&text).map(|word| word.as_str()) {
        // `URL` in `getURL`, and no longer one.
        if mixed && word.len() > 5 && word.bytes().all(|c| c.is_ascii_uppercase()) {
            return false;
        }
        if !SHORT.contains(&word.to_ascii_lowercase().as_str()) {
            letters += word.len();
            words += 1;
        }
    }
    NUMBER.find_iter(&text).count() <= 1 && (!(small && capital) || letters >= 3 * words)
}

/// What the path of an address is made of, `{id}` and `$metadata` included.
fn in_path(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '~' | ':' | '{' | '}' | '$')
}

/// The nearest place at or before `at` where `text` can be cut.
fn boundary(text: &str, mut at: usize) -> usize {
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// The part of the literal `text` that spells a path: `/orders/` of
/// `${base}/orders/${id}`, `users/list` of itself. `None` for what only looks like one:
/// a type like `text/html`, a file, a module, a text with spaces.
fn fixed_path(text: &str) -> Option<&str> {
    const TYPES: [&str; 9] = [
        "application/",
        "audio/",
        "font/",
        "image/",
        "message/",
        "model/",
        "multipart/",
        "text/",
        "video/",
    ];
    if text.len() > MAX_PATH || text.contains(char::is_whitespace) {
        return None;
    }
    // A template that starts with its base.
    let rest = match text.strip_prefix("${") {
        Some(rest) => &rest[rest.find('}')? + 1..],
        None => text,
    };
    let end = rest
        .find("${")
        .into_iter()
        .chain(rest.find(['?', '#']))
        .min()
        .unwrap_or(rest.len());
    let path = &rest[..end];
    let named = path.trim_start_matches('/');
    let file = path
        .rsplit('/')
        .next()
        .and_then(|last| last.rsplit_once('.'))
        .is_some_and(|(_, ending)| {
            !matches!(
                ending,
                "json" | "php" | "do" | "action" | "aspx" | "ashx" | "jsp"
            )
        });
    (path.contains('/')
        && !path.starts_with("//")
        && !path.contains("://")
        && named.len() >= 2
        && named.starts_with(|c: char| c.is_ascii_alphabetic())
        && path.chars().all(in_path)
        && !file
        && !TYPES.iter().any(|kind| path.starts_with(kind)))
    .then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`super::unread`] of a scan that reads for the first time.
    fn unread(scripts: &[(&str, &str)], known: &[&str], cut: &[&str]) -> Vec<Unread> {
        super::unread(scripts, known, cut, &Masked::default())
    }

    #[test]
    fn a_script_is_masked_once_whatever_its_name_is() {
        let kept = Masked::default();
        let read = |bodies: &[&str]| {
            let bodies: Vec<_> = bodies.iter().map(|body| (*body, false)).collect();
            kept.read(&bodies)
        };
        let first = read(&["a('/one', 'Kim')", "b('/two')", "a('/one', 'Kim')"]);
        assert_eq!(&*first[0], "a('/one', '...')");
        let second = read(&["c('/three')", "a('/one', 'Kim')"]);
        assert!(Arc::ptr_eq(&first[0], &first[2]) && Arc::ptr_eq(&first[0], &second[1]));
        // One that was cut is another text, and what is gone from the site is forgotten.
        let cut = kept.read(&[("a('/one', 'Kim')", true)]);
        assert!(!Arc::ptr_eq(&first[0], &cut[0]));
        assert_eq!(kept.texts.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_masked_scripts_are_kept_up_to_a_limit() {
        let kept = Masked {
            most: 30,
            ..Masked::default()
        };
        let bodies = [
            "a('/one');b('/two')",
            "a('/three');b('/four')",
            "c('/five')",
        ];
        let bodies = bodies.map(|body| (body, false));
        assert_eq!(kept.read(&bodies).len(), 3);
        let bytes = |kept: &Masked| -> usize {
            let texts = kept.texts.lock().unwrap();
            texts.values().map(|text| text.len()).sum()
        };
        // The second one is too long for what is left, the third one is not.
        assert_eq!(bytes(&kept), 19 + 10);
    }

    #[test]
    fn a_path_is_read_out_of_a_template() {
        assert_eq!(
            [
                fixed_path("/api/orders"),
                fixed_path("${this.base}/orders/${id}/lines"),
                fixed_path("users/list?page=1"),
                fixed_path("/report.json"),
            ],
            [
                Some("/api/orders"),
                Some("/orders/"),
                Some("users/list"),
                Some("/report.json"),
            ]
        );
    }

    #[test]
    fn what_only_looks_like_a_path_is_left_out() {
        for text in [
            "text/html",
            "./lib/a",
            "/img/logo.svg",
            "//cdn.test/x",
            "https://a.test/b",
            "and / or",
            "@scope/kit",
            "12/24",
            "/",
        ] {
            assert_eq!(fixed_path(text), None, "{text}");
        }
    }

    #[test]
    fn a_piece_has_no_value_in_it() {
        let body = r#"ask('GET', '/api/me'); s=s.replace(/'/g,"\'");S={"name":"Kim Lee"}"#;
        let found = unread(&[("s", body)], &[], &[]);
        assert_eq!(
            found[0].code,
            r#"ask('GET', '/api/me'); s=s.replace(/.../g,"...");S={"name":"..."}"#
        );
    }

    #[test]
    fn only_a_path_nobody_knows_is_a_piece() {
        let body = "class Api {\n  list() { return this.ask('GET', '/api/known') }\n  drop(id) { return this.ask('DELETE', `/api/orders/${id}`) }\n}";
        let found = unread(&[("https://a.test/app.js", body)], &["/api/known"], &[]);
        assert_eq!(
            found
                .iter()
                .map(|piece| (piece.script.as_str(), piece.line))
                .collect::<Vec<_>>(),
            [("https://a.test/app.js", 3)]
        );
    }

    /// The code of the pieces of the script `url` in `scripts`.
    fn pieces_of(url: &str, scripts: &[(&str, &str)], known: &[&str]) -> Vec<String> {
        let found = unread(scripts, known, &[]).into_iter();
        let of_it = found.filter(|piece| piece.script == url);
        of_it.map(|piece| piece.code).collect()
    }

    #[test]
    fn a_text_joined_with_a_base_is_an_address_and_brings_the_base_along() {
        let gap = "step(1);\n".repeat(100);
        let depot = ("depot", "const DEPOT = '/depot/ajax/';");
        let body = format!(
            "const DEPOT = \"/depot/ajax/\";\n{gap}function keep(form) {{ relay(DEPOT + \"keep_item.php\", form) }}\n\
             {gap}function gone(id) {{ relay(DEPOT + 'drop', id) }}\n{gap}say(NAME + 'drop', DEPOT + 'Kim', DEPOT + size)"
        );
        // The address of a page starts with the base.
        let known = ["https://a.test/depot/ajax/list.php"];
        let found = pieces_of("s", &[depot, ("s", &body)], &known);
        let shown = |code: &String| {
            let has = |text: &str| code.contains(text);
            (
                has("DEPOT = '/depot/ajax/';") || has("DEPOT = \"/depot/ajax/\";"),
                has("relay(DEPOT + \"keep_item.php\""),
                has("relay(DEPOT + 'drop'"),
                has("Kim"),
            )
        };
        assert_eq!(
            found.iter().map(shown).collect::<Vec<_>>(),
            // The base alone is no piece: what becomes of it stands in the two.
            [(true, true, false, false), (true, false, true, false)],
            "{found:?}"
        );
        // A call that is known starts no piece.
        let known = [
            known[0],
            "/depot/ajax/keep_item.php",
            "/depot/ajax/drop",
            "/depot/ajax/",
        ];
        assert_eq!(unread(&[("s", &body)], &known, &[]), []);
        // The base that nothing is joined with here is one: it can go into a client.
        let alone = "const DEPOT = '/depot/ajax/'; start(DEPOT)";
        assert_eq!(unread(&[("s", alone)], &known[..1], &[]).len(), 1);
        // Each script has its own constant before another one of the same name.
        let own = "var DEPOT = '/other/';\n".to_owned()
            + &gap
            + "relay(`${DEPOT}saveItem2.php?mode=add`)";
        let found = pieces_of("s", &[depot, ("s", &own)], &[]);
        assert!(
            found.len() == 1
                && found[0].starts_with("DEPOT = '/other/';\n")
                && found[0].ends_with("relay(`${DEPOT}saveItem2.php?mode=...`)"),
            "{found:?}"
        );
    }

    #[test]
    fn a_base_is_the_constant_its_name_means_where_it_stands() {
        let scripts = |body: &'static str| {
            let all = [("a", "const DEPOT='/depot/',e='/e/'"), ("s", body)];
            pieces_of("s", &all, &["/depot/", "/e/", "/own/", "/api/base/"]).len()
        };
        let cases = [
            ("relay(DEPOT+'drop')", 1),
            ("relay(`${DEPOT}drop.php`)", 1),
            // A short name counts in its own script only.
            ("relay(e+'drop')", 0),
            ("var e='/own/';relay(e+'drop')", 1),
            // Another `e` of the same script.
            ("var e='/own/';function f(e){return e+'drop'}", 0),
            (
                "function f(){var e='/own/'}function g(){return e+'drop'}",
                0,
            ),
            // A field is no constant, but for the one of a known object.
            ("relay(o.DEPOT+'drop',one().DEPOT+'drop')", 0),
            ("relay(`${o.DEPOT}drop.php`)", 0),
            ("var API={base:'/api/base/'};relay(API.base+'drop')", 1),
            ("var API={base:'/api/base/'};relay(o.base+'drop')", 0),
        ];
        assert_eq!(cases.map(|(body, _)| (body, scripts(body))), cases);
    }

    #[test]
    fn a_piece_was_read_when_each_of_its_paths_was() {
        let one = "a('/one');".to_owned() + &"x;".repeat(200);
        let two = "b('/two');".to_owned() + &"y;".repeat(200);
        let body = one + &two + "c('/three');d(DEPOT + 'drop')";
        let read = |scripts: &[(&str, &str)], known: &[&str]| unread(scripts, known, &[]);
        let first = read(&[("s", &body)], &[]);
        let was_read = |pieces: &[Unread]| {
            let read = first.iter().map(|piece| piece.code.as_str());
            pieces.iter().all(|piece| piece.was_read(read.clone()))
        };
        assert_eq!(first.len(), 1);
        // One of the paths is known now, so the piece is another one.
        let second = read(&[("t", &body)], &["/one"]);
        assert!(second[0].code != first[0].code && was_read(&second));
        // What the base is was not in it.
        let depot = [("u", "const DEPOT = '/depot/';"), ("s", &*body)];
        let third = read(&depot, &["/one", "/two", "/three", "/depot/"]);
        assert!(third.len() == 1 && !was_read(&third), "{third:?}");
        assert!(!was_read(&read(&[("s", "e('/four')")], &[])));
    }

    #[test]
    fn an_address_is_known_as_a_whole_and_not_as_a_part() {
        for (known, path, is) in [
            ("/api/orders", "/api/orders", true),
            ("https://a.test:8080/api/orders?page=1", "/api/orders", true),
            // The script leaves out the base, and adds the id.
            ("/api/orders", "${this.base}/orders", true),
            ("/api/orders/:id", "/api/orders/", true),
            ("/api/orders/{id}/lines", "${base}/orders/${id}/lines", true),
            ("/api/users/list", "users/list", true),
            // Its query is put together elsewhere.
            ("/api/orders?page=1", "/api/orders${query}", true),
            (
                "/api/orders?page=1",
                "/api/orders${e ? `?p=${e}` : ''}",
                true,
            ),
            ("/api/files/:id.json", "/api/files/${name}.json", true),
            // The start, the middle and the end of a longer one.
            ("/shop/ajax/list.php", "/shop/ajax/", false),
            ("/api/orders/lines", "/api/orders", false),
            ("/api/orders/:id/lines", "/orders/${id}", false),
            ("/api/my-orders", "orders", false),
            ("/api/orders/:id", "/api/orders/latest", false),
        ] {
            assert_eq!(
                is_known(&pattern(known), &pattern(path)),
                is,
                "{known} {path}"
            );
        }
    }

    #[test]
    fn the_name_of_a_server_file_stays_beside_a_plus_only() {
        for (script, stays) in [
            ("post(DIR + 'save_item.php')", true),
            ("post(DIR + 'getItem2.php')", true),
            ("post(DIR + 'kim.lee')", false),
            ("a = 'kim.php'", false),
            ("show('kim.php')", false),
        ] {
            assert_eq!(without_values(script) == script, stays, "{script}");
        }
    }

    #[test]
    fn a_string_with_an_escaped_quote_is_one_string() {
        let body = r#"say("he said \"/no/path\" there"); a('/api/orders')"#;
        let found = unread(&[("s", body)], &["/api/orders"], &[]);
        assert_eq!(found, []);
    }

    #[test]
    fn the_state_of_the_user_is_not_in_a_script_anymore() {
        let script = r#"window.__STATE__ = {"token":"Zk3aa81b","user":{"name":"Kim \"K\" Lee","id":8812345},
"menu":[{"href":"/orders/list"}]};
load(`Hello
Kim`); ask('post', '/api/orders/8812345')"#;
        let expected = r#"window.__STATE__ = {"token":"...","user":{"name":"...","id":0},
"menu":[{"href":"/orders/list"}]};
load(`...
`); ask('post', '/api/orders/:id')"#;
        assert_eq!(without_values(script), expected);
    }

    /// Statements as they stand in scripts, each with a quote in a place where a pattern
    /// would take it for a string, or with a value in one. They are all on one line.
    const STATEMENTS: [&str; 24] = [
        r#"window.S={"sessionId":"Zk3aa81bQ","name":"Kim Lee"}"#,
        r#"s=s.replace(/'/g,"\\'")"#,
        r#"t=/["'`]/.test("Kim Lee")"#,
        r#"if(a)/'/.test(b)"#,
        r#"if(a){b()}/"/.test(c)&&d("Kim Lee")"#,
        r#"while(f(a))/`/.test(b)"#,
        r#"x=(a+b)/2+"Kim Lee"+c/2"#,
        r#"i++/2;y='Kim Lee'/3"#,
        r#"y=a.in/2+'Kim Lee'/2"#,
        r#"z=a.if(b)/2+'Kim Lee'/2"#,
        r#"r=/[/'"]/.exec("Kim Lee")"#,
        r#"p=/\//.test('it\'s Kim Lee')"#,
        r#"function f(){return/"/.test('Kim Lee')}"#,
        r#"u=`${a?`it's Kim Lee`:'Kim Lee'} Kim Lee "`"#,
        r#"v=`\`Kim Lee ${{a:"Kim Lee"}.a}'`"#,
        r#"w=a<b/2?"Kim Lee":'Kim Lee'"#,
        r#"/* don't say "Kim Lee */"#,
        r#"q="a\\";e=["Kim Lee",'\\']"#,
        r#"g=a=>/'/.test(a);h=`Kim Lee`"#,
        r#"k={'a':1,"b":"Kim Lee",c:'Kim Lee',[d]:`Kim Lee`}"#,
        r#"get("/api/me?name=Kim&s=Zk3aa81bQ#Kim=Lee")"#,
        r#"get(`/api/me?name=Kim${a}Kim&s=${b}`)"#,
        r#"get('/api/keys/Zk3aa81bQ02Kim45x/use')"#,
        r#"l=a?.b/2+"Kim Lee"/2"#,
    ];

    #[test]
    fn a_quote_outside_a_string_uncovers_no_value_and_costs_no_path() {
        for one in STATEMENTS {
            for two in STATEMENTS {
                for three in [STATEMENTS[0], STATEMENTS[1], STATEMENTS[13]] {
                    let script = format!("{one};{two};{three};ask('DELETE','/api/orders')");
                    let shown = without_values(&script);
                    assert!(
                        !shown.contains("Kim")
                            && !shown.contains("Lee")
                            && !shown.contains("Zk3aa81bQ")
                            && shown.ends_with(";ask('DELETE','/api/orders')"),
                        "{script}\n{shown}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_line_that_cannot_be_read_keeps_its_paths_and_the_next_one_is_read() {
        let script = "a = 1;\nb('/api/me'); c = 'Kim\nd('/api/orders');\ne(\"Kim\"]; f('/x/y')\ng('/api/cart')";
        assert_eq!(
            without_values(script),
            "a = 1;\n'/api/me'\nd('/api/orders');\n'/x/y'\ng('/api/cart')"
        );
    }

    #[test]
    fn only_paths_are_kept_after_a_template_that_cannot_be_read() {
        let script = "a('/api/me');\nb(`${c)} Kim`);\nd('Kim', '/api/orders?of=Kim')";
        assert_eq!(
            without_values(script),
            "a('/api/me');\n\n'/api/orders?of=...'"
        );
        assert_eq!(without_values("a = `Kim Lee, '/api/me'"), "a = '/api/me'");
    }

    #[test]
    fn a_bundle_that_was_cut_inside_a_string_keeps_its_code() {
        let code = "class A{drop(e){return this.ask('DELETE',`/api/orders/${e}`)}}";
        for end in ["b('Kim Le", "b(/Kim[a-", "b(\"/api/me"] {
            let body = format!("{code}{end}");
            let found = unread(&[("s", &body)], &[], &["s"]);
            assert!(
                found.len() == 1
                    && found[0].code.starts_with(code)
                    && !found[0].code.contains("Kim"),
                "{found:?}"
            );
            // Nobody cut this one: a quote before can be misread.
            assert!(!unread(&[("s", &body)], &[], &[])[0].code.contains("class"));
        }
        // What is wrong inside of the body still is.
        let body = format!("{code}a('Kim\nb(\"Kim\"]; c('/x/y')");
        assert_eq!(masked(&body, true), without_values(&body));
    }

    #[test]
    fn a_string_goes_on_after_a_line_end_of_two_bytes() {
        let script = "m = 'Dear \\\r\nKim\\'s order';\r\nask('GET','/api/me')";
        assert_eq!(
            without_values(script),
            "m = '...'\n;\r\nask('GET','/api/me')"
        );
    }

    #[test]
    fn a_name_that_is_a_keyword_elsewhere_divides() {
        for script in [
            "var of=8;x=of/2;ask('GET','/api/orders')",
            "for(a of/.../.exec(b))ask('GET','/api/orders')",
        ] {
            assert_eq!(without_values(script), script);
        }
    }

    #[test]
    fn a_value_with_a_slash_is_no_path() {
        let state = r#"S={"sessionId":"aGVsbG9Xb3JsZA/KimLeeSecretKey","name":"Kim/Lee"}"#;
        assert_eq!(
            without_values(state),
            r#"S={"sessionId":"...","name":"..."}"#
        );
        for script in [
            "a={list:'orders/list',one:'/v2/orders/',url:'v2/orders'}",
            "a={base:'https://a.test/v2',method:'GET'}",
        ] {
            assert_eq!(without_values(script), script);
        }
    }

    #[test]
    fn a_text_with_a_slash_that_can_be_a_value_is_one_wherever_it_stands() {
        for script in [
            r#"sessionId = "aGVsbG9Xb3JsZA/KimLeeSecretKey""#,
            r#"init("aGVsbG9Xb3JsZA/KimLeeSecretKey")"#,
            r#"var apiSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY""#,
            r#"S={"friends":["Kim/Lee"]}"#,
            r#"S={"friends":["x","Kim/Lee"],"Kim/Lee":1,"aGVsbG9Xb3/bPxRfiKim":2}"#,
            r#"a ? "Kim/Lee" : "Kim/Lee""#,
            r#"return "Kim/Lee""#,
            r#"title + "Kim/Lee""#,
            r#""Kim/Lee" + title"#,
            r#"cache.get("Kim/Lee")"#,
            r#"a = "Kim/Lee?u=https://a.test""#,
            r#"S={"n":"Kim/Lee.json"}"#,
            "a = `Kim/Lee`",
            "a = `Kim/Lee-${b}`",
            "a = `${b}Kim/Lee`",
            // Also where an address stands.
            r#"send("POST", "aGVsbG9Xb3JsZA/KimLeeSecretKey")"#,
            r#"BASE + "aGVsbG9Xb3JsZA/KimLeeSecretKey""#,
            r#"S={"apiUrl":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}"#,
            "a = `${BASE}aGVsbG9Xb3JsZA/KimLeeSecretKey`",
        ] {
            let shown = without_values(script);
            assert!(
                !["Kim", "aGVs", "wJal", "bPxR"]
                    .iter()
                    .any(|value| shown.contains(value)),
                "{script}\n{shown}"
            );
        }
    }

    #[test]
    fn a_path_without_its_start_reaches_the_reader() {
        for script in [
            r#"BASE + "orders""#,
            r#"BASE + "list.php""#,
            r#"load("/api/v2/users")"#,
            r#"load("/Home/GetList")"#,
            r#"load("orders/open-items")"#,
            r#"a = ["v2/orders", "orders/list"]"#,
            r#"a = b ? "v2/orders" : "v2/carts""#,
            r#"load("users/{id}/lines", "users/:userId/lines")"#,
            r#"load("data/list.json", "ajax/saveItem.php", "Board/Save.aspx")"#,
            r#"ask("POST", "users/getUserById")"#,
            r#"link += "orders/getList""#,
            r#"BASE + "Home/GetList""#,
            r#"ajax({url:"Home/GetList"})"#,
            r#"a.getUrl("Items/Counts", b)+a.getUrl("Items/"+b+"/Images")"#,
            r#"$.post("Account/Login")"#,
            "load(`users/${id}/getLines`)",
            "load(`${BASE}Home/GetList/${id}`)",
        ] {
            assert_eq!(without_values(script), script);
        }
    }

    #[test]
    fn what_a_request_is_sent_to_is_an_address_whatever_its_letters_are() {
        let mut lost = Vec::new();
        for script in [
            r#"$.get("Home/GetList")"#,
            r#"axios.get("Account/Login",{params:a})"#,
            r#"http.delete("Board/Item/"+id)"#,
            r#"$.getJSON("Board/QnA")"#,
            r#"xhr.open("GET", "Board/Save")"#,
            r#"xhr.open(m, "Board/Save")"#,
            r#"send("POST", ctx + "Board/Save")"#,
            r#"$.post(a ? "Board/Add" : "Board/Edit", b)"#,
            r#"$.post(root() + "Board/Add", b)"#,
            r#"$.ajax({type:"POST",data:b(),url:"Board/Save"})"#,
            "http.get(`Home/GetList/${id}`)",
            "http.get(`${ctx}Home/GetList/${id}`)",
            // A variable that goes into one, or has the name of a method in it.
            r#"var u = "Board/Save"; $.post(u, a)"#,
            r#"var a=1,u="Board/Save";$.post(ctx+u,a)"#,
            r#"var u=a?"Board/Add":"Board/Edit";$("a").on("click",function(){$.post(u)})"#,
            r#"if(a){var u="Board/Add"}else{u="Board/Edit"}$.ajax({type:"POST",url:u})"#,
            "function f(a){var u;if(a)u=`Board/Edit/${a}`;xhr.open(\"POST\",u)}",
            r#"var u = "Board/Item/".concat(id); return this.getUrl(u, a)"#,
            r#"var u = "board/getList", userList = "user/getUserList""#,
            r#"u = "Board/getItem/" + id"#,
        ] {
            let names = ["\"click\"", "\"a\""];
            let script = names.iter().fold(script.to_owned(), |script, name| {
                script.replace(name, "\"...\"")
            });
            let shown = without_values(&script);
            if shown != script {
                lost.push(shown);
            }
        }
        assert!(lost.is_empty(), "{lost:#?}");
        // A key in it is masked alone.
        assert_eq!(
            without_values(r#"$.get("Home/Reset/aB3xK9q2LmN8pR4t/Run?k=Kim")"#),
            r#"$.get("Home/Reset/:id/Run?k=...")"#
        );
    }

    #[test]
    fn a_value_near_a_request_is_not_what_it_is_sent_to() {
        for script in [
            r#"localStorage.get("Kim/Lee");this.cache.put("Kim/Lee",a);params.delete("Kim/Lee")"#,
            r#"$.get("aGVsbG9Xb3JsZA/KimLeeSecretKey")"#,
            r#"$.post("/api/friends", "Kim/Lee")"#,
            r#"window.open("/chat", "Kim/Lee");window.open(u, "Kim/Lee");open(u, "Kim/Lee")"#,
            r#"$.post(url, {friend:"Kim/Lee"})"#,
            r#"$.get(url) + "Kim/Lee""#,
            r#"var u = "Kim/Lee""#,
            r#"var u = "Kim/Lee"; $.get(u.id); $.get(o.u); $.get(uu)"#,
            r#"var u = "Kim/Lee"; function f(u){$.get(u)}"#,
            r#"function f(e){if(a){const e="Kim/Lee";show(e)}t.get(e)}"#,
            r#"var sessionId = "kimLee/secretKimKey""#,
            r#"var token = "Kim/Lee"; $.post(token)"#,
            r#"currentUser = "kim/leeKim";userName = "kim/leeKim""#,
            r#"a == "kim/getKim""#,
            r#"u = "aGVsbG9Xb3JsZA/kimLeeSecretKey""#,
            r#"S={u:"kim/getKim"}"#,
            r#"S={"url":"Kim/aB3xK9q2LmN8pR4t"}"#,
            r#"var u = say(a ? "kim/getKim" : b)"#,
            "u = a ? 1 : 2\nreturn \"kim/getKim\"",
            r#"$.post({friend:a ? "Kim/Lee" : b, to:"Kim/Lee"})"#,
            r#"$.post(["Kim/Lee"])"#,
        ] {
            let shown = without_values(script).to_lowercase();
            assert!(!shown.contains("kim"), "{script}\n{shown}");
        }
    }

    #[test]
    fn a_part_of_a_path_in_small_letters_is_a_word_whatever_its_letters_are() {
        let names = [
            "searchproducts",
            "fetchtransactions",
            "batchprocess",
            "rechtsschutz",
            "matchschedule",
            "catchphrases",
            "searchstring",
            "healthcheckstatus",
            "branchschedules",
            "lunchspecials",
            "lengthschecks",
            "patchschemas",
            "geburtsschein",
            "wirtschaftspruefung",
            "watchthrough",
            "customerrecommendations",
            "listtxnrecords",
            "xmlhttprequests",
            "exportgrpcschema",
            "verifyjwtsession",
            "syncjobqueue",
            "checkjobqueue",
            "bulkjobqueue",
            "taskjobqueue",
            "backupjobqueue",
            "markjobqueued",
            "indexjobqueue",
            "linuxkvmhosts",
        ];
        for name in names {
            for script in [
                format!("go('/api/{name}')"),
                format!("go(`/api/{name}/${{id}}/{name}`)"),
                format!("go(BASE + '{name}')"),
                format!("go('/api/{name}-list/{name}2')"),
                format!("S={{\"{name}\":1}}"),
            ] {
                assert_eq!(without_values(&script), script);
            }
            // The page called it.
            let (known, script) = (format!("/api/{name}"), format!("go('/api/{name}')"));
            assert_eq!(unread(&[("s", &script)], &[&known], &[]), []);
        }
    }

    #[test]
    fn a_name_with_an_acronym_or_two_numbers_is_no_key() {
        for script in [
            "go('/api/getQnAList')",
            "go('/api/oauth2-v2-token')",
            "go('/files/s3-presigned-url-v2')",
            "go('/admin/getB2BOrderList')",
            "S={\"getQnAList\":1}",
        ] {
            assert_eq!(without_values(script), script);
        }
        // The letters and digits of such a name inside of a key say nothing.
        for key in [
            "k7s3mfqpzr",
            "kqs3mfqpzotuba7d",
            "a1b2c3e2efgh",
            "x509k2mp3qrt",
            "7qv2kzm3wx",
        ] {
            let script = format!("go('/share/{key}');S={{\"{key}\":1}}");
            assert_eq!(without_values(&script), "go('/share/:id');S={\":id\":1}");
        }
        // One that is still taken for a key is not the other one the page called.
        let script = "go('/api/getT1T2List')";
        let found = |known| unread(&[("s", script)], &[known], &[]).len();
        assert_eq!(["/api/getMyT1T2List", "/api/:id"].map(found), [1, 0]);
    }

    #[test]
    fn a_token_that_is_a_query_a_fragment_or_a_part_of_a_path_is_no_name() {
        for (script, shown) in [
            ("go('/verify?Zk3aa81bQ02Kim45x')", "go('/verify?...')"),
            ("go('/cb#Zk3aa81bQ02Kim45x')", "go('/cb#...')"),
            ("go('/cb?a=1&Zk3aa81b#Kim')", "go('/cb?a=...&...')"),
            ("go('/cb?aGVsbG9Xb3JsZA==')", "go('/cb?...=...')"),
            ("go('/cb?aGVsbG9=')", "go('/cb?...=')"),
            ("go(`/cb?${a}&Zk3aa81b`)", "go(`/cb?${a}&...`)"),
            ("a('/share/aB-cD_eF-gH_iJ-kL_9x')", "a('/share/:id')"),
            ("a('/share/aBcDeFgHiJkLmNoP/x')", "a('/share/:id/x')"),
            ("a(`/f/${b}/Zk3aa81bQ02Kim.pdf`)", "a(`/f/${b}/:id.pdf`)"),
            ("S={\"Zk3aa81bQ02Kim45x\":1}", "S={\":id\":1}"),
            ("S={\"deadbeefcafebabe\":1}", "S={\":id\":1}"),
            ("S={\"qwjzkxvbnmpl\":1}", "S={\":id\":1}"),
            ("a('/share/qwjzkxvbnmplrtgh')", "a('/share/:id')"),
            ("a(BASE + 'zhqkvyxowpjr')", "a(BASE + ':id')"),
            ("a('/INVITE/QWJZKXVBNMPL')", "a('/INVITE/:id')"),
            ("a('/share/deadbeefcafe')", "a('/share/:id')"),
            (
                "a('/share/qwjzkxvbnmplrtghqwjzkxvbnmplrtgh')",
                "a('/share/:id')",
            ),
        ] {
            assert_eq!(without_values(script), shown);
        }
        // What an address is made of stays.
        for script in [
            "go('/orders?')",
            "go('/orders?page=')",
            "go('/orders?a=...&orderBy=' + by)",
            "go(`/orders?page=${a}&pageSize=${b}`)",
            "go(`/orders?${query}`)",
            "go('/api/getUserById')",
            "go('/api/2024-01-31/notification-preferences')",
            "go('/OPEN_API/CUSTOMER_LIST')",
            "go('/rest/oauth2-credential')",
        ] {
            assert_eq!(without_values(script), script);
        }
        // The page called it with the key, also one with three small letters in a row.
        let called = |key: &str| {
            let known = format!("https://a.test/share/{key}");
            unread(&[("s", "a('/share/' + token)")], &[&known], &[]).len()
        };
        let keys = ["aB3xkqp9LmN8pR4t", "9fkzq3Lmn7RtUv2w", "aBcDeFgHiJkLmNoP"];
        assert_eq!(keys.map(called), [0, 0, 0]);
        assert_eq!(called("latest"), 1);
        let known = ["/share/aB-cD_eF-gH_iJ-kL_9x/open"];
        let script = "a('/share/aB-cD_eF-gH_iJ-kL_9x/open')";
        assert_eq!(unread(&[("s", script)], &known, &[]), []);
    }

    #[test]
    fn a_key_in_a_path_or_a_name_does_not_reach_a_piece() {
        let script = r#"a('/hooks/AKIAABCDEFGHIJKLMNOP/run');b('/reset/aB-cD_eF-gH_iJ-kL_9x');S={"kim@a.test":1,resetPassword:'/api/reset-mail'}"#;
        assert_eq!(
            unread(&[("s", script)], &[], &[])[0].code,
            r#"a('/hooks/:id/run');b('/reset/:id');S={":id":1,resetPassword:'/api/reset-mail'}"#
        );
    }

    #[test]
    fn a_long_regular_expression_ends_where_it_ends() {
        let script = format!("a=/[{}'\"]/;b('/api/me')", "x".repeat(5_000));
        assert_eq!(without_values(&script), "a=/.../;b('/api/me')");
    }

    #[test]
    fn an_address_keeps_its_names() {
        for (script, shown) in [
            (
                "'https://a.test:8080/v2/orders'",
                "'https://a.test:8080/v2/orders'",
            ),
            ("'https://kim:pw@a.test/v2/orders'", "'...'"),
            (
                "`https://${host}/orders?a=1&b=${b}2`",
                "`https://${host}/orders?a=...&b=${b}...`",
            ),
            ("'/orders/{id}/lines?page='", "'/orders/{id}/lines?page='"),
            ("`Order ${order.id} of Kim`", "`...${order.id}...`"),
        ] {
            assert_eq!(without_values(script), shown);
        }
    }

    #[test]
    fn the_words_a_path_is_put_together_from_stay() {
        for script in [
            "base + 'orders'",
            "url('users', id)",
            "['users', id, 'open-orders'].join('/')",
            "return 'orders' + '/' + id",
            "link += 'orders'",
            "this.apiRoot + 'orders'",
            "e + '/' + t + '-' + n",
            "'/api/' + 'orders'",
            "$.get(e + 'orders')",
            "var e='/api/';show(e + 'orders')",
            "send('POST', 'orders')",
            "load('orders', apiBase)",
            "load(apiBase, 'orders')",
            "go('/api/notifications/customerrecommendations')",
            "const API_PREFIX = 'shop'",
        ] {
            assert_eq!(without_values(script), script);
        }
    }

    #[test]
    fn the_version_of_an_api_stays() {
        let script = r#"T={ver:"v3",when:"2031-01",pin:"4711",day:"2031-01-15",v:"vera"}"#;
        assert_eq!(
            without_values(script),
            r#"T={ver:"v3",when:"2031-01",pin:"...",day:"...",v:"..."}"#
        );
    }

    #[test]
    fn a_plain_word_anywhere_else_is_a_value() {
        for script in [
            r#"window.S={"name":"kimlee","path":"kimlee","all":["kimlee","kimlee"]}"#,
            r#"cb({"name":"kimlee","all":["kimlee"]})"#,
            "setUser('kimlee')",
            "getUser('kimlee')",
            "App.init('kimlee', '/api/v1')",
            "setUser('kimlee', {\"url\":1})",
            "setTarget('kimlee', 'my path')",
            "a=['kimlee', b]",
            "a=['kimlee', b].join(' ')",
            "user = 'kimlee'",
            "user = 'kimlee' + b",
            "apiUser = 'kimlee'",
            "url == 'kimlee'",
            "a ? 'kimlee' : 'kimlee'",
            "url('Kimlee', 'kimlee7', 'kim lee', 'kim.lee')",
            "greet = 'hello ' + 'kimlee'",
            "'kimlee' + '</b>' + '<b>' + 'kimlee'",
            "text += 'kimlee'",
            "e + 'kimlee'",
            "var e='/api/';function f(e){return e + 'kimlee'}",
            "$.post(url, 'kimlee')",
            "window.open(u, 'kimlee');indexedDB.open('kimlee');show(imageUrl, 'kimlee')",
        ] {
            let shown = without_values(script).to_lowercase();
            assert!(!shown.contains("kim"), "{script}\n{shown}");
        }
    }

    #[test]
    fn a_choice_between_two_strings_is_no_field_name() {
        assert_eq!(
            without_values(r#"a = b ? "Kim" : "Lee""#),
            r#"a = b ? "..." : "...""#
        );
    }

    #[test]
    fn paths_that_stand_together_share_a_piece_and_far_ones_do_not() {
        let gap = "x;".repeat(PIECE);
        let body = format!("a('/one');a('/two');{gap}a('/three');");
        let found = unread(&[("s", &body)], &[], &[]);
        assert_eq!(
            found
                .iter()
                .map(|piece| {
                    ["/one", "/two", "/three"]
                        .into_iter()
                        .filter(|path| piece.code.contains(path))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>(),
            [vec!["/one", "/two"], vec!["/three"]]
        );
    }

    #[test]
    fn a_piece_is_cut_between_characters() {
        let body = format!(
            "{}a('/one'){}",
            "\u{ac00}".repeat(200),
            "\u{ac00}".repeat(200)
        );
        assert_eq!(unread(&[("s", &body)], &[], &[]).len(), 1);
    }
}
