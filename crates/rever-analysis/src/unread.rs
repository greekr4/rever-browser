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

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use crate::endpoint_template::template_path;
use crate::source_scan::{
    Tokens, is_word, last_word, literal_within, refill, template_end, template_text,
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
}

/// The pieces of `scripts`, each `(url, body)`, that spell a path none of `known` holds,
/// [`without_values`]. `known` are the addresses the static pass read and the ones in
/// traffic.
pub fn unread(scripts: &[(&str, &str)], known: &[&str]) -> Vec<Unread> {
    let mut out: Vec<Unread> = Vec::new();
    for (url, script) in scripts {
        let body = without_values(script);
        let body = body.as_str();
        // The piece being grown: where it starts and ends, and its first path.
        let mut piece: Option<(usize, usize, usize)> = None;
        let mut close = |piece: Option<(usize, usize, usize)>| {
            let Some((from, to, at)) = piece else { return };
            out.push(Unread {
                script: (*url).to_owned(),
                line: body[..at].bytes().filter(|b| *b == b'\n').count() + 1,
                code: body[boundary(body, from)..boundary(body, to)].to_owned(),
            });
        };
        for literal in LITERAL.find_iter(body) {
            let text = &body[literal.start() + 1..literal.end() - 1];
            let Some(path) = fixed_path(text) else {
                continue;
            };
            if known.iter().any(|known| known.contains(path)) {
                continue;
            }
            let from = literal.start().saturating_sub(AROUND);
            let to = (literal.end() + AROUND).min(body.len());
            piece = match piece {
                Some((start, end, at)) if from <= end && to - start <= PIECE => {
                    Some((start, to, at))
                }
                grown => {
                    close(grown);
                    Some((from, to, literal.start()))
                }
            };
        }
        close(piece);
    }
    out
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
/// lose their text. Every line keeps its number.
///
/// A line that JavaScript cannot have (a quote without its end, a bracket that closes
/// another one) says that a quote before it was misread. Nothing of that line is kept,
/// since what looks like code there can be the text of a string.
pub fn without_values(script: &str) -> String {
    refill();
    let bytes = script.as_bytes();
    let mut out = String::with_capacity(script.len());
    let mut open: Vec<Open> = Vec::new();
    let mut tokens = Tokens::new(script);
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
            (b'`', _) => Some((opens_a_path(script, start), false)),
            (b'}', Some(&Open::Template { path, query })) => {
                open.pop();
                Some((path, query))
            }
            _ => None,
        };
        if let Some((path, mut query)) = template {
            let (to, code) = template_text(bytes, start + 1);
            let text = script.get(start + 1..to - if code { 2 } else { 1 });
            // Without its end the rest of the script is this text.
            let Some(text) = text else { return out };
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
                        _ if names_a_field => text.to_owned(),
                        _ if in_a_path(script, &last, start..to, open.last()) => text.to_owned(),
                        _ => method_or_path(text).unwrap_or_else(|| format!("...{}", more(text))),
                    };
                    let quote = char::from(first);
                    out.push_str(&format!("{quote}{shown}{quote}"));
                    if let Some(Open::Round { asks, .. }) = open.last_mut() {
                        *asks = *asks || looks_like_a_request(text);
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
            // `a.in / 2` divides too.
            tokens.value |= word && after_dot;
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
            if open.iter().any(|it| matches!(it, Open::Template { .. })) {
                // The rest can be the text of the template.
                return out;
            }
            open.clear();
            let next = script[start..].find('\n').map(|at| start + at);
            let next = next.unwrap_or(script.len());
            (tokens.at, tokens.value, end, last) = (next, false, next, start..start);
        }
    }
}

/// Whether `string`, which follows the token `last` in `script`, is plain words of a path
/// and stands where code puts one together: beside a `+`, in the arguments of a request,
/// or in an array that is joined with `/`. The state of a user stands after a `:` or a
/// `=`, so a word there stays only when the name before the `=` is one of an address.
fn in_a_path(
    script: &str,
    last: &Range<usize>,
    string: Range<usize>,
    around: Option<&Open>,
) -> bool {
    const ADDRESS: [&str; 7] = ["base", "api", "url", "path", "endpoint", "host", "prefix"];
    let text = &script[string.start + 1..string.end - 1];
    let plain = |c: u8| c.is_ascii_lowercase() || matches!(c, b'-' | b'_' | b'/');
    if text.len() > 30 || !text.bytes().all(plain) {
        return false;
    }
    let near = &script[string.end..boundary(script, script.len().min(string.end + AROUND))];
    let next = near.trim_start().bytes().next();
    match script.as_bytes()[last.start] {
        b':' => false,
        b'=' => {
            let before = script[..last.start].trim_end();
            let name = words(last_word(before)).last();
            before.ends_with('+') || name.is_some_and(|name| ADDRESS.contains(&name.as_str()))
        }
        b'+' => true,
        _ if next == Some(b'+') => true,
        b'(' | b'[' | b',' if matches!(next, Some(b',' | b')' | b']')) => match around {
            Some(Open::Round { asks, .. }) => {
                let later = near
                    .split(['(', ')', '[', '{', ';'])
                    .next()
                    .unwrap_or_default();
                *asks || text.contains('/') || later.split(',').any(looks_like_a_request)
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

/// Whether a name or an argument looks like one of a request: `apiUrl`, `$http`, `'GET'`.
fn looks_like_a_request(text: &str) -> bool {
    const REQUEST: [&str; 12] = [
        "url", "path", "api", "request", "fetch", "get", "post", "put", "patch", "delete", "ajax",
        "http",
    ];
    !text.trim().contains(char::is_whitespace)
        && words(text).any(|word| REQUEST.contains(&word.as_str()))
}

/// The words of a name in lower case: `api` and `url` of `apiUrl` and `API_URL`.
fn words(name: &str) -> impl Iterator<Item = String> {
    static WORD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("[A-Z]?[a-z]+|[A-Z]+").expect("constant pattern"));
    WORD.find_iter(name)
        .map(|word| word.as_str().to_ascii_lowercase())
}

/// Whether the template that opens at `start` spells a path.
fn opens_a_path(script: &str, start: usize) -> bool {
    // A longer one is none.
    let window = &script.as_bytes()[..script.len().min(start + MAX_PATH + 2)];
    let end = template_end(window, start);
    window[end - 1] == b'`' && script.get(start + 1..end - 1).is_some_and(is_address)
}

/// Whether `text` spells a path, also behind the scheme and the host of a site.
fn is_address(text: &str) -> bool {
    match text.split_once("://") {
        Some(("http" | "https" | "ws" | "wss", rest)) => {
            let path = &rest[rest.find('/').unwrap_or(rest.len())..];
            matches!(path, "" | "/") || fixed_path(path).is_some()
        }
        _ => fixed_path(text).is_some(),
    }
}

/// The text of a string when it is a method or an address, the values of its query as
/// `...`.
fn method_or_path(text: &str) -> Option<String> {
    const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
    if METHODS.contains(&text.to_ascii_uppercase().as_str()) {
        return Some(text.to_owned());
    }
    path_part(text, &mut false).filter(|_| is_address(text))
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
        .map(|(at, pair)| match pair.split_once('=') {
            // The end of a value that began before a `${}`.
            _ if at == 0 && goes_on && !pair.is_empty() => "...".to_owned(),
            Some((name, value)) if !value.is_empty() => format!("{name}=..."),
            _ => pair.to_owned(),
        })
        .collect();
    let path = template_path(path);
    let named: Vec<&str> = path
        .split('/')
        .map(|part| if is_key(part) { ":id" } else { part })
        .collect();
    Some(format!("{}{}", named.join("/"), pairs.join("&")))
}

/// Whether the part `text` of a path is a key and no word: `aB3xK9q2LmN8pR4t`.
fn is_key(text: &str) -> bool {
    text.len() >= 16
        && text.bytes().all(|c| c.is_ascii_alphanumeric())
        && text.bytes().filter(u8::is_ascii_digit).count() >= 3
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
        let found = unread(&[("s", body)], &[]);
        assert_eq!(
            found[0].code,
            r#"ask('GET', '/api/me'); s=s.replace(/.../g,"...");S={"name":"..."}"#
        );
    }

    #[test]
    fn only_a_path_nobody_knows_is_a_piece() {
        let body = "class Api {\n  list() { return this.ask('GET', '/api/known') }\n  drop(id) { return this.ask('DELETE', `/api/orders/${id}`) }\n}";
        let found = unread(&[("https://a.test/app.js", body)], &["/api/known"]);
        assert_eq!(
            found
                .iter()
                .map(|piece| (piece.script.as_str(), piece.line))
                .collect::<Vec<_>>(),
            [("https://a.test/app.js", 3)]
        );
    }

    #[test]
    fn a_string_with_an_escaped_quote_is_one_string() {
        let body = r#"say("he said \"/no/path\" there"); a('/api/orders')"#;
        let found = unread(&[("s", body)], &["/api/orders"]);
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
    fn a_line_that_cannot_be_read_is_left_out_and_the_next_one_is_read() {
        let script = "a = 1;\nb('/api/me'); c = 'Kim\nd('/api/orders');\ne(\"Kim\"]; f('/x/y')\ng('/api/cart')";
        assert_eq!(
            without_values(script),
            "a = 1;\n\nd('/api/orders');\n\ng('/api/cart')"
        );
    }

    #[test]
    fn nothing_is_kept_after_a_template_that_cannot_be_read() {
        let script = "a('/api/me');\nb(`${c)} Kim`);\nd('Kim')";
        assert_eq!(without_values(script), "a('/api/me');\n");
        assert_eq!(without_values("a = `Kim Lee"), "a = `...`");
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
            ("'/orders/{id}/lines?draft'", "'/orders/{id}/lines?draft'"),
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
            "send('POST', 'orders')",
            "load('orders', apiBase)",
            "const API_PREFIX = 'shop'",
        ] {
            assert_eq!(without_values(script), script);
        }
    }

    #[test]
    fn a_plain_word_anywhere_else_is_a_value() {
        for script in [
            r#"window.S={"name":"kimlee","path":"kimlee","all":["kimlee","kimlee"]}"#,
            r#"cb({"name":"kimlee","all":["kimlee"]})"#,
            "setUser('kimlee')",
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
        let found = unread(&[("s", &body)], &[]);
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
        assert_eq!(unread(&[("s", &body)], &[]).len(), 1);
    }
}
