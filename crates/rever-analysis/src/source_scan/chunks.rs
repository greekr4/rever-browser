//! The pieces of a build of webpack or rspack that no page loaded. Their names stand in a small
//! function of the build: `r.u=e=>"js/"+({12:"admin"}[e]||e)+"."+{12:"5c1c",45:"9e0b"}[e]+".js"`.
//! Before webpack 5 the same is written beside a script element: `a.src=r.p+"js/"+..`. The function
//! is read as text and never run. One that is not understood gives nothing: a wrong address is a
//! useless request at the site. Where no script says in which folder the names begin, it is the one
//! of the script ([`Builds::named_by`]).

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use url::Url;

use super::files::above;
use super::{MAX_URL, Piece, Tokens, is_word, pieces, spend, split_top, top};

/// How much code of one function is read: the tables of some thousand pieces.
const LONGEST: usize = 512 * 1024;
/// Brackets in brackets that are read.
const DEPTH: usize = 8;
/// The ids that are read at once, of all functions.
const MOST: usize = 5_000;
/// How far behind its function a build says where its files stand.
const NEAR: usize = 32 * 1024;

/// `r.u=e=>`, `r.u=function(e)` and, before webpack 5, `r.p+`.
static START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"([\w$]+)\.(?:(u)\s*=\s*(?:function\s*[\w$]*\s*\(\s*([\w$]*)[^()]*\)|\(?\s*([\w$]+)\s*\)?\s*=>)|p\s*\+)\s*",
    )
    .expect("constant pattern")
});
/// `r.p=`: the folder that all names begin in.
static FOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([\w$]+)\.p\s*=\s*").expect("constant pattern"));
/// `r.h()` and `r.h().slice(0,8)`: the hash of the whole build.
static HASH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([\w$]+)\.h\(\)(?:\.(?:slice|substr|substring)\(0,\s*(\d+)\))?$")
        .expect("constant pattern")
});
/// `r.h=()=>"5bd13e79e7426aa3fa0c"`.
static HASH_IS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"([\w$]+)\.h\s*=\s*(?:function\s*\(\)\s*\{\s*return|\(\)\s*=>)\s*\(?\s*["'`](\w+)["'`]"#,
    )
    .expect("constant pattern")
});
/// The code asks for pieces: `r.e(12).then(`, each of `Promise.all([r.e(12),r.e(45)]).then(` and, in
/// webpack 1, `r.e(12,function`. One of a list ends where the next one begins.
static ASKS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"[\w$]+\.e\(\s*(?:/\*[^*]*\*/\s*)?([^(),\s]{1,200})\s*(?:(,\s*function\b)|[^()\n]{0,200}\)\s*(?:((?:\]\s*\)\s*)?\.then\()|,?\s*))",
    )
    .expect("constant pattern")
});
/// The list that the pieces of one build are put in: `self.webpackChunkshop`.
static BUILD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:webpack|rspack)(?:Chunk|Jsonp)[\w$]*").expect("constant pattern")
});

/// The name of the build of webpack or rspack that `body` is from.
fn build_of(body: &str) -> Option<&str> {
    // `import(/* webpackChunkName: "admin" */ "./admin.js")` is code before a build.
    let mut names = BUILD.find_iter(body);
    let name = names.find(|name| !body[name.end()..].trim_start().starts_with(':'));
    name.map(|name| name.as_str())
}

/// One part of the text that such a function puts together for the id of a piece.
enum Part {
    Text(String),
    /// The id itself.
    Id,
    /// `{12:"admin"}[e]`.
    Table(HashMap<String, String>),
    /// `a||b`.
    Either(Vec<Part>),
    /// `a+b`.
    Joined(Vec<Part>),
    /// `e===12?a:e===45?b:c`: each part with the ids it is for, and the one for all others.
    Chosen(Vec<(Vec<String>, Part)>, Option<Box<Part>>),
}

impl Part {
    /// Adds the text for the piece `id` to `out`. None when the function has none for it, or a
    /// longer one than an address.
    fn write(&self, id: &str, out: &mut String) -> Option<()> {
        let from = out.len();
        match self {
            Self::Text(text) => out.push_str(text),
            Self::Id => out.push_str(id),
            Self::Table(table) => out.push_str(table.get(id)?),
            Self::Either(parts) => {
                let mut parts = parts.iter();
                parts.find(|part| {
                    let has = part.write(id, out).is_some() && out.len() > from;
                    if !has {
                        out.truncate(from);
                    }
                    has
                })?;
            }
            Self::Joined(parts) => parts.iter().try_for_each(|part| part.write(id, out))?,
            Self::Chosen(cases, other) => {
                let case = cases
                    .iter()
                    .find(|(ids, _)| ids.iter().any(|one| one == id));
                let part = case.map(|(_, part)| part).or(other.as_deref())?;
                part.write(id, out)?;
            }
        }
        (out.len() <= MAX_URL).then_some(())
    }

    fn text(&self, id: &str) -> Option<String> {
        let mut out = String::new();
        self.write(id, &mut out).map(|()| out)
    }
}

/// `code` without the white space and the comments before it.
fn bare(code: &str) -> &str {
    let mut code = code.trim();
    while let Some((b'#', comment)) = Tokens::new(code).next() {
        code = code[comment.end..].trim_start();
    }
    code
}

/// The text of a literal, with no part of it computed or escaped.
fn literal(code: &str) -> Option<String> {
    match pieces(code)[..] {
        [] => Some(String::new()),
        [Piece::Text(text)] => plain(text),
        _ => None,
    }
}

/// `text` when nothing in it is escaped and it can be a part of an address.
fn plain(text: &str) -> Option<String> {
    (text.len() <= MAX_URL && !text.contains('\\')).then(|| text.to_owned())
}

/// The name of a property as JavaScript has it: `12`, `"12"`, and `1e3` for `1000`.
fn key(code: &str) -> Option<String> {
    if code.starts_with(|c: char| c.is_ascii_digit()) {
        let number: f64 = code.parse().ok()?;
        return (number.fract() == 0.0 && number < 1e15).then(|| format!("{number:.0}"));
    }
    if !code.is_empty() && code.bytes().all(is_word) {
        return plain(code);
    }
    literal(code)
}

/// The function that is read.
struct Reader<'a, 'b> {
    body: &'a str,
    /// The name that it has for the id.
    id: Option<&'a str>,
    /// Whether the code uses it.
    by_id: bool,
    /// The ids that it names.
    ids: Vec<String>,
    /// The parts that were read: what putting one name together costs.
    parts: usize,
    /// The hashes of the builds in `body`, by the name of their function.
    hashes: &'b OnceCell<HashMap<&'a str, &'a str>>,
}

impl<'a> Reader<'a, '_> {
    /// Whether `code` is the name for the id. Where no parameter says it, the first name met is.
    fn is_id(&mut self, code: &'a str) -> bool {
        let word = !code.is_empty() && code.bytes().all(is_word);
        let id =
            word && !code.as_bytes()[0].is_ascii_digit() && *self.id.get_or_insert(code) == code;
        self.by_id |= id;
        id
    }

    /// The code of a function behind its `{`: `if(e===12)return a;return b`.
    fn function(&mut self, code: &'a str) -> Option<Part> {
        let (mut cases, mut rest) = (Vec::new(), bare(code));
        while let Some(case) = rest.strip_prefix("if") {
            let test = case.trim_start().strip_prefix('(')?;
            let end = top(test, b"");
            let then = bare(test.get(end + 1..)?);
            let block = then.strip_prefix('{');
            let value = bare(block.unwrap_or(then)).strip_prefix("return")?;
            let stop = top(value, b";");
            cases.push((self.tested(&test[..end])?, self.part(&value[..stop], 0)?));
            rest = bare(value[stop..].trim_start_matches(';'));
            if block.is_some() {
                rest = bare(rest.strip_prefix('}')?);
            }
            rest = bare(rest.strip_prefix("else").unwrap_or(rest));
        }
        let last = match rest.strip_prefix("return") {
            Some(value) => Some(self.part(&value[..top(value, b";")], 0)?),
            None if rest.starts_with('}') => None,
            None => return None,
        };
        match cases.is_empty() {
            true => last,
            false => Some(Part::Chosen(cases, last.map(Box::new))),
        }
    }

    /// `e===12?a:e===45?b:c`.
    fn part(&mut self, code: &'a str, depth: usize) -> Option<Part> {
        if depth == DEPTH {
            return None;
        }
        let (mut cases, mut rest) = (Vec::new(), bare(code));
        loop {
            let at = top(rest, b"?");
            let Some(then) = rest[at..].strip_prefix('?') else {
                break;
            };
            let end = top(then, b":");
            let other = then[end..].strip_prefix(':')?;
            let ids = self.tested(&rest[..at])?;
            cases.push((ids, self.part(&then[..end], depth + 1)?));
            rest = other;
        }
        let last = self.either(rest, depth)?;
        Some(match cases.is_empty() {
            true => last,
            false => Part::Chosen(cases, Some(Box::new(last))),
        })
    }

    /// The ids that `test` is true for: `e===12`, `"admin"===e||"team"===e`, `{12:1,45:1}[e]`.
    fn tested(&mut self, test: &'a str) -> Option<Vec<String>> {
        let mut ids = Vec::new();
        for one in split_top(bare(test), b'|') {
            if one.is_empty() {
                continue;
            }
            if one.starts_with(['{', '(']) {
                let Part::Table(table) = self.one(one, 0)? else {
                    return None;
                };
                ids.extend(table.into_keys());
                continue;
            }
            let (a, b) = one.split_once("===").or_else(|| one.split_once("=="))?;
            let (a, b) = (a.trim(), b.trim());
            let other = match self.is_id(a) {
                true => b,
                false if self.is_id(b) => a,
                false => return None,
            };
            ids.push(key(other)?);
        }
        self.parts += ids.len();
        self.ids.extend(ids.iter().cloned());
        Some(ids)
    }

    /// `a||b`.
    fn either(&mut self, code: &'a str, depth: usize) -> Option<Part> {
        let parts = split_top(code, b'|');
        if parts.len() == 1 {
            return self.joined(code, depth);
        }
        // Between the two bars stands nothing.
        if parts.len().is_multiple_of(2)
            || parts.iter().skip(1).step_by(2).any(|gap| !gap.is_empty())
        {
            return None;
        }
        let parts = parts.into_iter().step_by(2);
        let parts = parts.map(|part| self.joined(part, depth));
        parts.collect::<Option<_>>().map(Part::Either)
    }

    /// `a+b`, `"a".concat(b)` and a template.
    fn joined(&mut self, code: &'a str, depth: usize) -> Option<Part> {
        let pieces = pieces(code);
        self.parts += pieces.len();
        let parts = pieces.into_iter().map(|piece| match piece {
            Piece::Text(text) => plain(text).map(Part::Text),
            // `${a||b}`: what a template puts in stands in no brackets.
            Piece::Code(inner) if inner.len() < code.len() => self.part(inner, depth + 1),
            Piece::Code(code) => self.one(code, depth),
        });
        parts.collect::<Option<_>>().map(Part::Joined)
    }

    /// The id, a table or something in brackets.
    fn one(&mut self, code: &'a str, depth: usize) -> Option<Part> {
        let code = bare(code);
        let (table, index) = if let Some(inner) = code.strip_prefix('(') {
            let end = top(inner, b"");
            let after = inner.get(end + 1..)?.trim_start();
            if after.is_empty() {
                return self.part(&inner[..end], depth + 1);
            }
            (bare(&inner[..end]).strip_prefix('{')?, after)
        } else if let Some(inner) = code.strip_prefix('{') {
            (inner, inner.get(top(inner, b"") + 1..)?.trim_start())
        } else if self.is_id(code) {
            return Some(Part::Id);
        } else {
            return self.hash(code).map(Part::Text);
        };
        if !self.is_id(index.strip_prefix('[')?.strip_suffix(']')?.trim()) {
            return None;
        }
        let mut names = HashMap::new();
        for entry in split_top(table, b',') {
            let at = top(entry, b":");
            let value = entry.get(at + 1..).unwrap_or_default().trim();
            // The last comma, and `__proto__:null`.
            if entry.is_empty() || value == "null" {
                continue;
            }
            let id = key(entry[..at].trim())?;
            let name = match value.bytes().all(|c| c.is_ascii_digit()) {
                true if !value.is_empty() => value.to_owned(),
                _ => literal(value)?,
            };
            self.ids.push(id.clone());
            names.insert(id, name);
        }
        Some(Part::Table(names))
    }

    /// The hash of the build that `code` asks for.
    fn hash(&self, code: &str) -> Option<String> {
        let asks = HASH.captures(code)?;
        let hashes = self.hashes.get_or_init(|| {
            let mut hashes = HashMap::new();
            for is in HASH_IS.captures_iter(self.body) {
                let (_, [name, hash]) = is.extract();
                hashes.entry(name).or_insert(hash);
            }
            hashes
        });
        let hash = hashes.get(&asks[1])?;
        let most = asks
            .get(2)
            .map_or(Some(MAX_URL), |n| n.as_str().parse().ok())?;
        Some(hash.chars().take(most.min(MAX_URL)).collect())
    }
}

/// The folder that the build `of` puts before its names, where the code behind its function says
/// one: `r.p="/app/"`. `r.p=e+"../"` begins at the script itself, `own`. One that is relative to
/// the page, `""`, or computed is not known here.
fn folder(of: &str, code: &str, own: &Url) -> Option<Url> {
    let code = &code[..code.floor_char_boundary(NEAR)];
    let mut set = FOLDER.captures_iter(code).filter(|set| &set[1] == of);
    let value = &code[set.next()?.get(0)?.end()..];
    match pieces(&value[..top(value, b",;")])[..] {
        [Piece::Text(text)] if text.starts_with('/') || text.contains("://") => own.join(text).ok(),
        [Piece::Code(_), .., Piece::Text(up)] if up.replace("../", "").is_empty() => {
            own.join(up).ok()
        }
        _ => None,
    }
}

/// Whether `path` is the name of a script. The table of the style sheets has the same shape.
fn is_script(path: &str) -> bool {
    let file = path.split(['?', '#']).next().unwrap_or_default();
    let file = file.rsplit('/').next().unwrap_or_default();
    let stem = file.strip_suffix(".js").or(file.strip_suffix(".mjs"));
    stem.is_some_and(|stem| !stem.is_empty())
        && path.len() <= MAX_URL
        && !path.contains(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
}

/// The builds among the scripts of one reading.
///
/// shortcut: a build whose names have no hash has no table with all of its pieces. Those that the
/// scripts of the reading ask for with their number are known, and not those that a piece read later
/// asks for. Keep the function of the build for the next reading when that is missed.
pub(super) struct Builds<'a> {
    /// The scripts, by their address and their text.
    scripts: &'a [(&'a str, &'a str)],
    /// The addresses of the files that were loaded, without a query.
    loaded: &'a HashSet<String>,
    /// The build that each script is from.
    names: OnceCell<Vec<Option<&'a str>>>,
    /// The ids that the code of a build asks for.
    asked: HashMap<Option<&'a str>, Vec<String>>,
    /// How many ids are still read.
    room: usize,
}

impl<'a> Builds<'a> {
    pub(super) fn new(scripts: &'a [(&'a str, &'a str)], loaded: &'a HashSet<String>) -> Self {
        Self {
            scripts,
            loaded,
            names: OnceCell::new(),
            asked: HashMap::new(),
            room: MOST,
        }
    }

    /// The build that the script `at` is from.
    pub(super) fn name(&self, at: usize) -> Option<&'a str> {
        let names = || {
            self.scripts
                .iter()
                .map(|(_, body)| build_of(body))
                .collect()
        };
        self.names.get_or_init(names)[at]
    }

    /// The ids that the code of the build `name` asks for.
    fn asked(&mut self, name: Option<&'a str>) -> &[String] {
        if !self.asked.contains_key(&name) {
            let of_build = (0..self.scripts.len()).filter(|at| self.name(*at) == name);
            let asked = asked_for(of_build.map(|at| self.scripts[at].1));
            self.asked.insert(name, asked);
        }
        &self.asked[&name]
    }

    /// The files that the script `at` names and that were not loaded, as far as the budget of the
    /// reading goes.
    pub(super) fn named_by(&mut self, at: usize) -> Vec<String> {
        let mut out = Vec::new();
        let (script, body) = self.scripts[at];
        let Ok(own) = Url::parse(script) else {
            return out;
        };
        let hashes = OnceCell::new();
        for start in START.captures_iter(body) {
            if self.room == 0 || !spend(start[0].len()) {
                break;
            }
            let code = &body[start.get(0).map_or(0, |all| all.end())..];
            let code = &code[..code.floor_char_boundary(LONGEST)];
            let id = start.get(3).or(start.get(4)).map(|id| id.as_str());
            let mut reader = Reader {
                body,
                id: id.filter(|id| !id.is_empty()),
                by_id: false,
                ids: Vec::new(),
                parts: 0,
                hashes: &hashes,
            };
            let function = start.get(2).is_some();
            let part = match code.strip_prefix('{').filter(|_| function) {
                Some(code) => reader.function(code),
                None => reader.part(&code[..top(code, b",;")], 0),
            };
            // `r.p+"logo.png"` has no id. What was read when the budget ended can be half of it.
            let whole = spend(0) && (function || !reader.ids.is_empty());
            let Some(part) = part.filter(|_| whole) else {
                continue;
            };
            let mut ids = reader.ids;
            if !reader.by_id {
                // The only piece there is: `r.u=e=>"js/admin.5c1c.js"`.
                ids.push(String::new());
            } else if part.text("-").is_some() {
                // Another build on the site has other ids.
                ids.extend_from_slice(self.asked(self.name(at)));
            }
            let mut read = HashSet::new();
            let paths = ids.iter().filter(|id| read.insert(*id)).take(self.room);
            self.room = self.room.saturating_sub(ids.len().max(1));
            let paths: Vec<String> = paths
                .take_while(|_| spend(reader.parts + self.loaded.len()))
                .filter_map(|id| part.text(id))
                .map(|path| path.trim_start_matches("./").to_owned())
                .filter(|path| is_script(path))
                .collect();
            if paths.is_empty() || !spend(NEAR) {
                continue;
            }
            // Where one of them was loaded from says it for all of them.
            let mut from: HashSet<&str> = HashSet::new();
            for path in &paths {
                let file = path.split(['?', '#']).next().unwrap_or(path);
                let starts = self.loaded.iter().filter_map(|url| url.strip_suffix(file));
                from.extend(starts.filter(|start| start.ends_with('/')));
            }
            let from = from.iter().next().filter(|_| from.len() == 1);
            let from = from.and_then(|from| Url::parse(from).ok());
            let from = from.or_else(|| folder(&start[1], code, &own));
            for path in paths {
                let url = match &from {
                    Some(from) => from.join(&path).ok(),
                    None => above(&own, &path).or_else(|| own.join(&path).ok()),
                };
                let Some(url) = url.filter(|url| url.origin() == own.origin()) else {
                    continue;
                };
                let mut file = url.clone();
                file.set_query(None);
                file.set_fragment(None);
                if !self.loaded.contains(file.as_str()) {
                    out.push(url.to_string());
                }
            }
        }
        out
    }
}

/// The ids of the pieces that the code of `scripts` asks for.
fn asked_for<'a>(scripts: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut out = Vec::new();
    for body in scripts {
        // Those of a list count when the code waits for all of it.
        let (mut list, mut end) = (Vec::new(), 0);
        for asks in ASKS.captures_iter(body) {
            if out.len() + list.len() >= MOST {
                break;
            }
            let (Some(all), Some(id)) = (asks.get(0), asks.get(1)) else {
                continue;
            };
            if all.start() != end {
                list.clear();
            }
            end = all.end();
            // `r.e(n)`: a name says nothing.
            let id = id.as_str();
            let known =
                id.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '"' | '\'' | '`'));
            let id = known.then(|| key(id)).flatten();
            if asks.get(2).is_some() {
                out.extend(id);
                continue;
            }
            list.extend(id);
            if asks.get(3).is_some() {
                out.append(&mut list);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source_scan::refill;

    const MAIN: &str = "https://a.test/app/js/main.77aa.js";

    /// What a script at [`MAIN`] with `body` names, without the folder of the app.
    fn named(body: &str) -> Vec<String> {
        named_by(MAIN, body, &[])
    }

    fn named_by(script: &str, body: &str, loaded: &[&str]) -> Vec<String> {
        refill();
        let loaded = loaded.iter().map(|url| (*url).to_owned()).collect();
        let scripts = [(script, body)];
        let found = Builds::new(&scripts, &loaded).named_by(0).into_iter();
        let short = |url: String| url.replace("https://a.test/app/", "");
        let mut found: Vec<String> = found.map(short).collect();
        // Two ids can have the same file.
        found.dedup();
        found
    }

    /// The shapes that webpack 1 to 5, rspack and Next.js wrote for a small app of ours.
    #[test]
    fn the_table_of_a_build_names_its_pieces() {
        let shapes: [(&str, &[&str]); 16] = [
            // The names, and the hashes. 45 has no name, so its id stands for it.
            (
                r#"r.u=e=>"js/"+({12:"admin"}[e]||e)+"."+{12:"5c1c",45:"9e0b"}[e]+".chunk.js",r.miniCssF=e=>"css/"+{12:"admin"}[e]+".css""#,
                &["js/admin.5c1c.chunk.js", "js/45.9e0b.chunk.js"],
            ),
            (
                r#"r.u=e=>"js/"+({__proto__:null,12:"admin"}[e]||e)+"."+{12:"5c1c"}[e]+".js""#,
                &["js/admin.5c1c.js"],
            ),
            (
                r#"r.u=e=>"js/"+(({12:"admin"})[e]||e)+"."+({12:"5c1c",45:"9e0b"})[e]+".js""#,
                &["js/admin.5c1c.js", "js/45.9e0b.js"],
            ),
            // The only one with a name.
            (
                r#"r.u=function(e){return"js/"+(12===e?"admin":e)+"."+({12:"5c1c",45:"9e0b"})[e]+".js"}"#,
                &["js/admin.5c1c.js", "js/45.9e0b.js"],
            ),
            // Only hashes.
            (
                r#"r.u=function(e){return"js/"+{12:"5c1c",45:"9e0b"}[e]+".js"}"#,
                &["js/5c1c.js", "js/9e0b.js"],
            ),
            (
                r#"r.u=e=>"js/"+e+"."+{1e3:"5c1c",45:"9e0b"}[e]+".js""#,
                &["js/1000.5c1c.js", "js/45.9e0b.js"],
            ),
            (
                r#"r.u=e=>"js/"+({12:"admin"}[e]||e)+".js?v="+{12:"5c1c",45:"9e0b"}[e]"#,
                &["js/admin.js?v=5c1c", "js/45.js?v=9e0b"],
            ),
            // The hash of the whole build.
            (
                r#"r.u=e=>"js/"+({12:"admin"}[e]||e)+"."+r.h().slice(0,4)+".js",r.h=()=>"5bd13e79""#,
                &["js/admin.5bd1.js"],
            ),
            // Spelled out for some, and put together for the others.
            (
                r#"r.u=e=>12===e?"js/pages/admin-5c1c.js":e==="team"||e===7?"js/team.js":"js/"+e+"."+{45:"9e0b"}[e]+".js""#,
                &["js/pages/admin-5c1c.js", "js/team.js", "js/45.9e0b.js"],
            ),
            (
                r#"r.u=e=>{if(e===12)return"js/admin-5c1c.js";if({45:1,46:1}[e])return"js/both.js"}"#,
                &["js/admin-5c1c.js", "js/both.js"],
            ),
            // Not minified.
            (
                r#"/******/ r.u = (chunkId) => {
                    // return url for filenames not based on template
                    if (chunkId === "admin") return "js/admin.js";
                    // return url for filenames based on template
                    return "js/" + chunkId + "." + {"src_team_js":"9e0b"}[chunkId] + ".js";
                }"#,
                &["js/admin.js", "js/src_team_js.9e0b.js"],
            ),
            (
                r#"r.u=e=>`js/${({12:"admin"})[e]||e}.${{12:"5c1c",45:`9e0b`}[e]}.js`"#,
                &["js/admin.5c1c.js", "js/45.9e0b.js"],
            ),
            (
                r#"r.u=function(e){return"js/".concat({12:"admin"}[e]||e,".").concat({12:"5c1c"}[e],".js")}"#,
                &["js/admin.5c1c.js"],
            ),
            (r#"r.u=e=>"js/admin.5c1c.js""#, &["js/admin.5c1c.js"]),
            // Before webpack 5: beside a script element, or in a function there.
            (
                r#"c.async=!0,c.src=r.p+"js/"+({1:"admin"}[t]||t)+"."+{1:"5c1c",7:"9e0b"}[t]+".js",o.appendChild(c),r.m=t"#,
                &["js/admin.5c1c.js", "js/7.9e0b.js"],
            ),
            (
                r#"a.src=function(e){return r.p+"js/"+({0:"admin"}[e]||e)+"."+{0:"5c1c"}[e]+".js"}(e);var l"#,
                &["js/admin.5c1c.js"],
            ),
        ];
        for (body, files) in shapes {
            let mut found = named(&format!(r#"{body},r.p="/app/""#));
            let mut files = files.to_vec();
            found.sort();
            files.sort_unstable();
            assert_eq!(found, files, "{body}");
        }
    }

    #[test]
    fn what_is_not_understood_gives_nothing() {
        for body in [
            // A second name, a call, the index of another table, a value that is computed.
            r#"r.u=e=>"js/"+{12:"admin"}[e]+"."+version+".js""#,
            r#"r.u=e=>"js/"+name({12:"admin"}[e])+".js""#,
            r#"r.u=e=>"js/"+{12:"admin"}[ids[e]]+".js""#,
            r#"r.u=e=>"js/"+{12:"admin"+v}[e]+".js""#,
            r#"r.u=e=>"js/"+{12:"\u0061dmin"}[e]+".js""#,
            r#"r.u=e=>e>12?"js/a.js":"js/"+{12:"admin"}[e]+".js""#,
            // The hash stands elsewhere.
            r#"r.u=e=>"js/"+{12:"admin"}[e]+"."+r.h()+".js""#,
            // Style sheets, pictures and one file that is no piece.
            r#"r.u=e=>"css/"+{12:"admin"}[e]+".css""#,
            r#"x=r.p+"img/"+{12:"admin"}[e]+".png",y=r.p+"js/worker.js""#,
            // Cut off, and other functions with this name.
            r#"r.u=e=>"js/"+({12:"admin"}[e"#,
            r#"r.u=e=>e*2;a.u=b=>b;c.u=function(d){return}"#,
        ] {
            assert_eq!(named(body), Vec::<String>::new(), "{body}");
        }
    }

    #[test]
    fn deep_brackets_end_the_reading() {
        let body = format!(
            "r.u=e=>{}\"js/a.js\"{}",
            "(".repeat(50_000),
            ")".repeat(50_000)
        );
        assert!(named(&body).is_empty());
    }

    #[test]
    fn a_build_without_hashes_has_the_pieces_that_its_code_asks_for() {
        let of = |code: &str| {
            named(&format!(
                r#"{code};r.u=e=>({{12:"admin"}}[e]||e)+".chunk.js",r.p="/app/""#
            ))
        };
        let code = r#"a=()=>r.e(12).then(r.bind(r,3)),b=()=>Promise.all([r.e(45),r.e("part")]).then(c);x.e(9);r.e(n).then(d)"#;
        let all = ["admin.chunk.js", "45.chunk.js", "part.chunk.js"];
        assert_eq!(of(code), all);
        // Not minified, and in webpack 1.
        let code = r#"r.e(/*! import() | part */ "part").then(c);n.e(45,function(t){n(1)(t)})"#;
        assert_eq!(of(code), ["admin.chunk.js", "part.chunk.js", "45.chunk.js"]);
        // One with hashes has none for the others.
        let hashed = r#"r.e(45).then(c);r.u=e=>e+"."+{12:"5c1c"}[e]+".js",r.p="/app/""#;
        assert_eq!(named(hashed), ["12.5c1c.js"]);
    }

    #[test]
    fn a_build_gets_no_ids_of_another_one_on_the_site() {
        let build = |name: &str, id: &str| {
            format!(r#"self.webpackChunk{name}=[];r.e({id}).then(c);r.u=e=>"{name}/"+e+".js""#)
        };
        let scripts = [build("shop", "12"), build("desk", "45")];
        let scripts = scripts.each_ref().map(|body| (MAIN, body.as_str()));
        refill();
        let loaded = HashSet::new();
        let mut builds = Builds::new(&scripts, &loaded);
        let found = [builds.named_by(0), builds.named_by(1)].concat();
        let folder = "https://a.test/app/js";
        assert_eq!(
            found,
            [
                format!("{folder}/shop/12.js"),
                format!("{folder}/desk/45.js")
            ]
        );
    }

    #[test]
    fn a_script_written_to_be_slow_ends_after_so_many_ids() {
        let ids: String = (0..MOST).map(|n| format!("r.e({n}).then(c);")).collect();
        let body = ids + &r#"r.u=e=>"js/"+e+".js";"#.repeat(1_000);
        assert_eq!(named(&body).len(), MOST);
    }

    #[test]
    fn the_tables_of_a_very_large_build_are_read() {
        let table = |name: &str| -> String {
            let entry = |id: usize| format!(r#"{id}:"{name}-{id:020x}","#);
            (0..MOST).map(entry).collect()
        };
        let (names, hashes) = (table("page"), table("5c1c"));
        let body = format!(r#"r.u=e=>"js/"+({{{names}}}[e]||e)+"."+{{{hashes}}}[e]+".js""#);
        assert_eq!(named(&body).len(), MOST);
    }

    #[test]
    fn a_text_that_is_longer_than_an_address_names_no_piece() {
        let long = "a".repeat(MAX_URL + 1);
        for body in [
            format!(r#"r.u=e=>"{long}"+{{12:"5c1c"}}[e]+".js""#),
            format!(r#"r.u=e=>"js/"+{{12:"{long}"}}[e]+".js""#),
            // Short parts of a long name, and a number that is a long one.
            format!(r#"r.u=e=>{}{{12:"5c1c"}}[e]+".js""#, "e+".repeat(MAX_URL)),
            format!(r#"r.u=e=>"js/"+{{"{long}":"5c1c"}}[e]+".js""#),
        ] {
            assert_eq!(named(&body), Vec::<String>::new(), "{}", &body[..20]);
        }
    }

    /// The list goes on up to its end, but nothing waits for it.
    #[test]
    fn a_list_that_nothing_waits_for_asks_for_no_piece() {
        let of = |code: &str| asked_for([code].into_iter());
        assert_eq!(of("[r.e(1),r.e(2)];r.e(3).then(c)"), ["3"]);
        assert_eq!(
            of("r.e(1),x,r.e(2)\n , r.e(n), r.e(4) ] ) .then(c)"),
            ["2", "4"]
        );
        assert_eq!(of("r.e(1),r.e(2,function(){"), ["2"]);
    }

    #[test]
    fn the_folder_is_the_one_of_the_build_or_of_its_script() {
        let of = |set: &str| named(&format!(r#"r.u=e=>"js/"+{{12:"5c1c"}}[e]+".js",{set}"#));
        let absolute = "https://a.test/js/5c1c.js";
        assert_eq!(of(r#"r.p="/""#), [absolute]);
        assert_eq!(of(r#"r.p="//a.test/""#), [absolute]);
        // The host of another site, which no scan asks.
        assert!(of(r#"r.p="https://cdn.test/""#).is_empty());
        // Relative to the page, computed, of something else or not there: the folder of the script.
        let own = [
            r#"r.p="""#,
            "r.p=window.base",
            r#"r.p=e+"../""#,
            r#"x.p="/x/""#,
            "",
        ];
        for set in own {
            assert_eq!(of(set), ["js/5c1c.js"], "{set}");
        }
        let body = r#"r.u=e=>"chunks/"+{12:"5c1c"}[e]+".js""#;
        assert_eq!(named(body), ["js/chunks/5c1c.js"]);
        assert_eq!(named(&format!(r#"{body},r.p=e+"../""#)), ["chunks/5c1c.js"]);
        assert_eq!(
            named(r#"r.u=e=>e+"."+{12:"5c1c"}[e]+".js",r.p="""#),
            ["js/12.5c1c.js"]
        );
    }

    #[test]
    fn a_piece_that_a_page_loaded_says_where_the_others_are() {
        let body = r#"r.u=e=>"js/"+{12:"5c1c",45:"9e0b",46:"77aa"}[e]+".js?v=1",r.p="/""#;
        let loaded = ["https://a.test/app/build/js/9e0b.js"];
        assert_eq!(
            named_by(MAIN, body, &loaded),
            ["build/js/5c1c.js?v=1", "build/js/77aa.js?v=1"]
        );
    }
}
