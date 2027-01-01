//! `refused_path_probe`: whether an address that the site refuses opens under another spelling.
//!
//! A rule that looks at the path as it was typed knows `/desk/people` and not `/Desk/people`,
//! `/desk//people` or `/desk/%70eople`. The router behind it takes them all, so the rule is no
//! door. Every address of the site that answered 401 or 403 to the user, or led to the login,
//! is asked once in each other spelling, as that user, and once with each header that says
//! where a request comes from or goes to: a site can believe `X-Forwarded-For: 127.0.0.1`.
//! Nothing but GET goes out.
//!
//! An answer opens an address when it is a 200 that is no login and that says something of its
//! own, twice: not in the refusal, not in what the site says to two addresses it does not have
//! in the same spelling, and not the words of the address. The address itself is asked before
//! and after, and has to be refused both times.

use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock, PoisonError};
use std::time::Duration;

use regex::Regex;
use rever_analysis::endpoint_template::fold_items;
use rever_core::traffic::StoredRequest;
use rever_scope::fence::{beyond_a_yes, is_lab_host, is_loopback_host};
use rever_scope::scope::port_key;
use rever_tools_api::sent::{PageFetch, PageFetches, SEEN_IN_PAGE, SentLog};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{
    RawResponse, build_raw_request, parse_raw_response, send_raw_over_socket, turned_away,
};
use serde_json::{Value, json};
use url::Url;

use crate::args::{text, validate};
use crate::common::random_nonce;
use crate::csrf::words;
use crate::idor::{header, partition_cookie_header, with_credentials};
use crate::{pretty, schema};

const RAW_TIMEOUT: Duration = Duration::from_secs(5);
/// Addresses that are asked at most, and letters of an answer in the result.
const ADDRESSES: usize = 40;
const SHOWN: usize = 300;

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("built-in pattern compiles")
}

/// Whether an address is one for signing in.
pub(crate) fn is_sign_in(address: &str) -> bool {
    static PLACE: LazyLock<Regex> =
        LazyLock::new(|| regex(r"(?i)\b(?:log|sign)[-_]?in\b|/auth\b|/sso\b|/sessions?/new\b"));
    PLACE.is_match(address)
}

/// Whether an answer asks for a login.
fn is_login(answer: &RawResponse) -> bool {
    static PASSWORD: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"(?i)<input[^>]*\btype\s*=\s*["']?password"#));
    let to = answer.headers.iter().find(|(name, _)| name == "location");
    match to.filter(|_| (300..400).contains(&answer.status)) {
        Some((_, to)) => is_sign_in(to),
        None => answer.status == 200 && PASSWORD.is_match(&answer.body),
    }
}

/// Whether an answer refuses: by its status, or by the way to the login. A page with a field
/// for a password can be the settings of somebody who is signed in.
fn is_refused(answer: &RawResponse) -> bool {
    matches!(answer.status, 401 | 403) || (300..400).contains(&answer.status) && is_login(answer)
}

/// `text` with its first letter in the other case.
fn other_case(text: &str) -> Option<String> {
    let at = text.find(|c: char| c.is_ascii_alphabetic())?;
    let mut bytes = text.as_bytes().to_vec();
    bytes[at] ^= 0x20;
    String::from_utf8(bytes).ok()
}

/// The other spellings of `path`, each with what is other about it.
fn spellings(path: &str) -> Vec<(&'static str, String)> {
    let path = match path.trim_end_matches('/') {
        "" => return Vec::new(),
        path => path,
    };
    let (folder, last) = path.rsplit_once('/').unwrap_or(("", path));
    let capitals = match path.contains(|c: char| c.is_ascii_lowercase()) {
        true => path.to_ascii_uppercase(),
        false => path.to_ascii_lowercase(),
    };
    let coded = last.find(|c: char| c.is_ascii_alphabetic()).map(|at| {
        let letter = last.as_bytes()[at];
        format!("{folder}/{}%{letter:02x}{}", &last[..at], &last[at + 1..])
    });
    let mut all = vec![
        ("first letter", other_case(path)),
        (
            "last part",
            other_case(last).map(|last| format!("{folder}/{last}")),
        ),
        ("capitals", Some(capitals)),
        ("slash at the end", Some(format!("{path}/"))),
        ("two slashes", Some(format!("/{path}"))),
        (
            "two slashes inside",
            (!folder.is_empty()).then(|| format!("{folder}//{last}")),
        ),
        ("a dot", Some(format!("/.{path}"))),
        ("a coded letter", coded),
        (
            "a coded slash",
            (!folder.is_empty()).then(|| format!("{folder}%2f{last}")),
        ),
        ("a parameter", Some(format!("{path};x"))),
        ("an ending", Some(format!("{path}.json"))),
        ("a coded space", Some(format!("{path}%20"))),
    ];
    let mut seen = BTreeSet::from([path.to_owned()]);
    all.retain(|(_, other)| {
        other
            .as_ref()
            .is_some_and(|other| seen.insert(other.clone()))
    });
    all.into_iter()
        .filter_map(|(what, other)| Some((what, other?)))
        .collect()
}

/// Headers that name an address inside or another path, for a site that believes them. `{}` is
/// the address that is refused.
const BELIEVED: [(&str, &str); 7] = [
    ("X-Forwarded-For", "127.0.0.1"),
    ("X-Real-IP", "127.0.0.1"),
    ("X-Client-IP", "127.0.0.1"),
    ("Forwarded", "for=127.0.0.1"),
    ("X-Original-URL", "{}"),
    ("X-Rewrite-URL", "{}"),
    ("Referer", "{}"),
];

/// One way to ask for an address that is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Way {
    how: &'static str,
    path: String,
    header: Option<(&'static str, String)>,
}

/// The other ways to ask for `path` of the site at `origin`.
fn ways(origin: &Url, path: &str) -> Vec<Way> {
    let spelled = spellings(path).into_iter().map(|(how, path)| Way {
        how,
        path,
        header: None,
    });
    let believed = BELIEVED.iter().map(|(name, value)| {
        let whole = match *name {
            "Referer" => format!("{}{path}", origin.origin().ascii_serialization()),
            _ => path.to_owned(),
        };
        // The front of the site lets its first page pass, and the header names the other one.
        let front = ["X-Original-URL", "X-Rewrite-URL"].contains(name);
        Way {
            how: name,
            path: if front {
                "/".to_owned()
            } else {
                path.to_owned()
            },
            header: Some((*name, value.replace("{}", &whole))),
        }
    });
    spelled.chain(believed).collect()
}

/// Words that only the opened address says, at least, and how often it is asked for them once
/// more.
const OWN: usize = 2;
const TIMES: usize = 4;

/// Who asks: the user of the browser, with the headers that the pages send.
struct User {
    headers: Vec<(String, String)>,
}

impl User {
    fn without_session(&self) -> Self {
        let mut headers = self.headers.clone();
        headers.retain(|(name, _)| {
            !["authorization", "cookie"].contains(&name.to_ascii_lowercase().as_str())
        });
        Self { headers }
    }

    fn ask(
        &self,
        origin: &Url,
        path: &str,
        header: Option<&(&str, String)>,
    ) -> Option<RawResponse> {
        let host = origin.host_str()?;
        let port = origin.port_or_known_default()?;
        let to = format!("{host}:{port}");
        let mut headers = self.headers.clone();
        if let Some((name, value)) = header {
            headers.retain(|(own, _)| !own.eq_ignore_ascii_case(name));
            headers.push(((*name).to_owned(), value.clone()));
        }
        let request = build_raw_request("GET", path, &headers, None, &to);
        let tls = origin.scheme() == "https";
        let raw = send_raw_over_socket(host, port, request.as_bytes(), tls, RAW_TIMEOUT).ok()?;
        let silent = |answer: &RawResponse| {
            answer.status == 0 || turned_away(answer.status, &answer.headers)
        };
        Some(parse_raw_response(&raw)).filter(|answer| !silent(answer))
    }
}

/// What opened an address.
struct Opened {
    way: Way,
    refused: RawResponse,
    answer: RawResponse,
}

/// Asks for `path` of the site in the other ways. `None` when it is not refused or stays so.
fn open(user: &User, origin: &Url, path: &str, query: &str) -> Option<Opened> {
    let ask = |way: &Way| user.ask(origin, &format!("{}{query}", way.path), way.header.as_ref());
    let plain = Way {
        how: "",
        path: path.to_owned(),
        header: None,
    };
    let refused = ask(&plain).filter(is_refused)?;
    // The first page of a site is in no folder.
    let folder = path.trim_end_matches('/').rsplit_once('/');
    let folder = folder.map_or("", |(folder, _)| folder);
    let nobody = format!("{folder}/{}", random_nonce());
    let nobody_else = format!("{folder}/{}", random_nonce());
    let absent = [ways(origin, &nobody), ways(origin, &nobody_else)];
    let of_path = words(&path.replace(['/', '-', '_', '.'], " "));
    for way in ways(origin, path) {
        let Some(answer) = ask(&way) else { continue };
        if answer.status != 200 {
            continue;
        }
        // What only this answer says: not the refusal, not what a site gives to an address that
        // it does not have in the same way, not its first page, and not the address itself. A
        // list for the staff can have a field for a password, and so has the login: that is what
        // somebody without a session gets there.
        let mut common = words(&refused.body);
        common.extend(of_path.iter().cloned());
        let same_way = |ways: &Vec<Way>| ways.iter().find(|other| other.how == way.how).cloned();
        let mut controls: Vec<Way> = absent.iter().filter_map(same_way).collect();
        if way.path == "/" {
            let front = Way {
                how: "",
                path: "/".to_owned(),
                header: None,
            };
            controls.extend([front.clone(), front]);
        }
        if is_login(&answer) {
            let nobody = user.without_session();
            let login = nobody.ask(origin, &format!("{}{query}", way.path), way.header.as_ref());
            let Some(login) = login else { continue };
            common.extend(words(&login.body));
        }
        // A page can show other entries at each call. Its own words are in every answer, and in
        // none of the others.
        let mut own = words(&answer.body);
        let stays = (0..TIMES).all(|_| {
            for control in &controls {
                let Some(control) = ask(control) else {
                    return false;
                };
                common.extend(words(&control.body));
            }
            let Some(again) = ask(&way).filter(|again| again.status == 200) else {
                return false;
            };
            let again = words(&again.body);
            own.retain(|word| again.contains(word) && !common.contains(word));
            own.len() >= OWN
        });
        if !stays {
            continue;
        }
        // The user did not get the right to it in between.
        if ask(&plain).is_some_and(|again| is_refused(&again)) {
            return Some(Opened {
                way,
                refused,
                answer,
            });
        }
    }
    None
}

pub struct RefusedPathProbe;

impl Tool for RefusedPathProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "refused_path_probe",
            "Ask every address of a site that answered 401 or 403 to the signed-in user, or led to the login, once in about ten other spellings of its path (another case, a slash more, a dot, a coded letter or slash, a parameter or an ending) and with seven headers that name an address inside or another path (X-Forwarded-For, X-Original-URL, Referer and the like). A rule that looks at the path as it was typed does not know them, and the router behind it does. An address is open (`vulnerable`) when one of them gets a 200 that is no login and says something twice that neither the refusal nor an address that the site does not have says, while the address itself is refused before and after. Sends GET only, over raw sockets, as the user of the browser. Gated to loopback / lab hosts.",
            schema(
                json!({
                    "baseUrl": { "type": "string", "description": "An address of the site, e.g. http://localhost:3000/" }
                }),
                &["baseUrl"],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            let base = text(&args, "baseUrl").unwrap_or_default();
            let Ok(origin) = Url::parse(base) else {
                return err(format!("no valid URL: {base}"));
            };
            if !is_loopback_host(base) && !is_lab_host(base) {
                return err(
                    "refused_path_probe sends raw sockets, gated to loopback / lab hosts. Mark the host as a lab target if you own it.",
                );
            }
            let mut rows: Vec<Arc<StoredRequest>> = {
                let traffic = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                traffic.live_snapshot()
            };
            let site = port_key(base);
            rows.retain(|row| port_key(&row.url) == site);
            // Of the pages: a session sends a token that it changed, too.
            let user = User {
                headers: user_headers(&rows, partition_cookie_header(ctx, base).await),
            };
            let sent = ctx.state::<SentLog>().rows().into_iter();
            rows.extend(sent.filter(|row| port_key(&row.url) == site));
            let addresses = refused_in(&rows, &ctx.state::<PageFetches>().all());
            let mut opened = Vec::new();
            for url in &addresses {
                let query = url
                    .query()
                    .map_or(String::new(), |query| format!("?{query}"));
                if let Some(open) = open(&user, &origin, url.path(), &query) {
                    opened.push((url, open));
                }
            }
            let shown = |answer: &RawResponse| -> String {
                let text = answer.body.split_whitespace().collect::<Vec<_>>().join(" ");
                text.chars().take(SHOWN).collect()
            };
            let rows: Vec<Value> = opened
                .iter()
                .map(|(url, open)| {
                    json!({
                        "address": url.path(),
                        "refusedWith": open.refused.status,
                        "opensAs": open.way.path,
                        "how": open.way.how,
                        "header": open.way.header.as_ref().map(|(name, value)| format!("{name}: {value}")),
                        "status": open.answer.status,
                        "answer": shown(&open.answer),
                    })
                })
                .collect();
            ok(pretty(&json!({
                "vulnerable": !rows.is_empty(),
                "verdict": if rows.is_empty() { "not_vulnerable" } else { "confirmed" },
                "url": opened.first().map(|(url, _)| url.as_str()),
                // First, for who reads only the start of it.
                "addresses": opened
                    .iter()
                    .map(|(url, open)| match &open.way.header {
                        Some((name, value)) => format!("{} with {name}: {value}", url.path()),
                        None => format!("{} as {}", url.path(), open.way.path),
                    })
                    .collect::<Vec<_>>(),
                "opened": rows,
                "asked": addresses.len(),
            })))
        })
    }
}

/// The addresses that `rows` say are refused, one of each kind: nobody got them. Those that a
/// search for paths guessed (`fetches`) come last: a site can refuse every address it does not
/// have, and these would take the places of the ones it has.
fn refused_in(rows: &[Arc<StoredRequest>], fetches: &[PageFetch]) -> Vec<Url> {
    let guessed = fetches.iter().filter_map(|fetch| fetch.row_in(rows));
    let guessed: BTreeSet<&str> = guessed.map(|row| row.request_id.as_str()).collect();
    let answered = |row: &StoredRequest| {
        let empty = rever_core::traffic::Headers::default();
        let headers = row.response_headers.as_ref().unwrap_or(&empty);
        RawResponse {
            status: row.status.unwrap_or_default(),
            headers: header(headers, "location")
                .map(|to| ("location".to_owned(), to))
                .into_iter()
                .collect(),
            body: row.response_body.clone().unwrap_or_default(),
            ..RawResponse::default()
        }
    };
    let read = rows
        .iter()
        .filter(|row| row.method.eq_ignore_ascii_case("GET") && row.resource_type != SEEN_IN_PAGE);
    let (mut open, mut refused) = (BTreeSet::new(), Vec::new());
    for row in read {
        let Ok(mut url) = Url::parse(&row.url) else {
            continue;
        };
        url.set_fragment(None);
        // It would sign the user out, or delete.
        if beyond_a_yes("GET", url.as_str()).is_some() {
            continue;
        }
        let answer = answered(row);
        if is_refused(&answer) {
            refused.push((guessed.contains(row.request_id.as_str()), url));
        } else if (200..300).contains(&answer.status) && !is_login(&answer) {
            open.insert(url.path().to_owned());
        }
    }
    refused.sort_by_key(|(guess, _)| *guess);
    let mut refused: Vec<Url> = refused.into_iter().map(|(_, url)| url).collect();
    let mut kinds = BTreeSet::new();
    // The login itself, and an address that somebody got, are not refused.
    refused.retain(|url| !open.contains(url.path()) && kinds.insert(fold_items(url.path())));
    refused.truncate(ADDRESSES);
    refused
}

/// The headers of the newest call of a page that somebody signed in sent, with the cookies of
/// the browser.
fn user_headers(rows: &[Arc<StoredRequest>], cookies: Option<String>) -> Vec<(String, String)> {
    let signed_in = |row: &&Arc<StoredRequest>| {
        let headers = row.request_headers.iter().flatten();
        let mut names = headers.map(|(name, _)| name.to_ascii_lowercase());
        matches!(row.status, Some(200..300))
            && names.any(|name| ["authorization", "cookie"].contains(&name.as_str()))
    };
    let newest = rows
        .iter()
        .filter(signed_in)
        .max_by_key(|row| row.started_at);
    let headers = newest.and_then(|row| row.request_headers.clone());
    let headers = headers.unwrap_or_default();
    let cookie = cookies.or_else(|| header(&headers, "cookie"));
    let authorization = header(&headers, "authorization");
    let mut headers = with_credentials(&headers, cookie.as_deref(), authorization.as_deref());
    // Of a call with a body, and what makes an answer short or packed.
    headers.retain(|(name, _)| {
        let name = name.to_ascii_lowercase();
        let other = ["content-", "if-"]
            .iter()
            .any(|start| name.starts_with(start));
        !other && !["accept-encoding", "range"].contains(&name.as_str())
    });
    headers
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::listening::Listening;

    #[test]
    fn a_path_has_about_ten_other_spellings() {
        let others: Vec<String> = spellings("/desk/people")
            .into_iter()
            .map(|(_, path)| path)
            .collect();
        assert_eq!(
            others,
            [
                "/Desk/people",
                "/desk/People",
                "/DESK/PEOPLE",
                "/desk/people/",
                "//desk/people",
                "/desk//people",
                "/./desk/people",
                "/desk/%70eople",
                "/desk%2fpeople",
                "/desk/people;x",
                "/desk/people.json",
                "/desk/people%20",
            ]
        );
        assert_eq!(spellings("/"), []);
        assert!(spellings("/7").iter().all(|(_, path)| path != "/7"));
    }

    /// A site on this computer that answers with `answer` to a path and its headers.
    fn serve(answer: fn(&str, &str) -> (u16, String)) -> Listening {
        use std::io::{Read, Write};
        Listening::new(move |mut socket| {
            let mut head = [0; 4096];
            let read = socket.read(&mut head).unwrap_or(0);
            let head = String::from_utf8_lossy(&head[..read]).into_owned();
            let (status, body) = answer(head.split(' ').nth(1).unwrap_or_default(), &head);
            let length = body.len();
            let _ = write!(
                socket,
                "HTTP/1.1 {status} X\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
            );
        })
    }

    fn address(site: &Listening) -> Url {
        Url::parse(&format!("http://127.0.0.1:{}/", site.port)).unwrap()
    }

    #[test]
    fn an_address_is_open_when_the_answer_says_something_of_its_own() {
        const REFUSED: &str = "<p>Not for you</p>";
        const LIST: &str = "<h1>People</h1><li>Ann Bell</li><li>Carl Dorn</li>";
        let user = User { headers: vec![] };
        let opens = |site: &Listening| {
            let open = open(&user, &address(site), "/desk/people", "");
            open.map(|open| open.way.how)
        };
        // The rule knows one spelling, the router all.
        let typed = serve(|path, _| match path.eq_ignore_ascii_case("/desk/people") {
            true if path == "/desk/people" => (403, REFUSED.to_owned()),
            true => (200, LIST.to_owned()),
            false => (404, "<p>No such page</p>".to_owned()),
        });
        assert_eq!(opens(&typed), Some("first letter"));
        // The front believes a header, and the first page is another one.
        let front = serve(|path, head| match path {
            "/desk/people" => (403, REFUSED.to_owned()),
            "/" if head.contains("X-Rewrite-URL: /desk/people") => (200, LIST.to_owned()),
            "/" => (200, "<p>Welcome to the desk</p>".to_owned()),
            _ => (404, "<p>No such page</p>".to_owned()),
        });
        assert_eq!(opens(&front), Some("X-Rewrite-URL"));
        // The first page itself, which has no other spelling.
        let first = serve(|path, head| match path {
            "/" if head.contains("X-Forwarded-For: 127.0.0.1") => (200, LIST.to_owned()),
            "/" => (401, REFUSED.to_owned()),
            _ => (404, "<p>No such page</p>".to_owned()),
        });
        let open_first = open(&user, &address(&first), "/", "");
        assert_eq!(open_first.map(|open| open.way.how), Some("X-Forwarded-For"));
        // One page for all, with the address in it and with other entries at each call.
        let all = serve(|path, _| {
            static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(7);
            let next = |seed: usize| seed.wrapping_mul(1_103_515_245).wrapping_add(12_345) >> 3;
            let mut seed = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let entries = (0..3).map(|_| {
                seed = next(seed);
                [
                    "ann bell", "bo carr", "cy dorn", "di eker", "ed fox", "flo gray", "gil hunt",
                    "ida jung", "jo kerr", "kai lund", "lea moor", "max nash",
                ][seed % 12]
            });
            let entries: Vec<&str> = entries.collect();
            match path {
                "/desk/people" => (403, REFUSED.to_owned()),
                "/" => (
                    200,
                    format!("<p>Welcome, new here: {}</p>", entries.join(", ")),
                ),
                _ => (
                    200,
                    format!("<p>Nothing at {path}, but {}</p>", entries.join(", ")),
                ),
            }
        });
        for _ in 0..5 {
            assert_eq!(opens(&all), None);
        }
        // A list for the staff has a field for the password of a new one, and a login for
        // everybody else.
        let staff = serve(|path, head| match (path, head.contains("Cookie: ")) {
            ("/desk/people", _) => (403, REFUSED.to_owned()),
            ("/Desk/people", true) => (200, format!("{LIST}<input type=password>")),
            (_, false) => (200, "<p>Sign in</p><input type=password>".to_owned()),
            _ => (404, "<p>No such page</p>".to_owned()),
        });
        let user = User {
            headers: vec![("Cookie".to_owned(), "s=1".to_owned())],
        };
        let open = open(&user, &address(&staff), "/desk/people", "");
        assert_eq!(open.map(|open| open.way.how), Some("first letter"));
    }

    #[test]
    fn only_what_is_refused_is_asked_and_never_the_way_out() {
        let row = |path: &str, status: u16, to: &str, body: &str| {
            let to = Some(("location".to_owned(), to.to_owned())).filter(|(_, to)| !to.is_empty());
            Arc::new(StoredRequest {
                method: "GET".to_owned(),
                url: format!("http://127.0.0.1:8099{path}"),
                status: Some(status),
                response_headers: Some(to.into_iter().collect()),
                response_body: Some(body.to_owned()),
                ..StoredRequest::default()
            })
        };
        let rows = [
            row("/desk/people", 403, "", "no"),
            row("/desk/money", 302, "/login", ""),
            row("/logout", 302, "/login", ""),
            row("/desk/people/delete?id=7", 403, "", "no"),
            row(
                "/settings",
                200,
                "",
                r#"<input type="password" name="new">"#,
            ),
        ];
        // Somebody without a session got the login here.
        let login = row(
            "/desk/money",
            200,
            "",
            r#"<input type="password" name="pass">"#,
        );
        let rows = [&rows[..], &[login]].concat();
        let asked = refused_in(&rows, &[]);
        let paths: Vec<&str> = asked.iter().map(Url::path).collect();
        assert_eq!(paths, ["/desk/people", "/desk/money"]);
    }

    /// A site that refuses every address it does not have, and a search that asked for more of
    /// them than are looked at.
    #[test]
    fn the_guesses_of_a_search_do_not_take_the_place_of_a_refused_page() {
        let at = |path: &str| format!("http://127.0.0.1:8099{path}");
        let row = |id: usize, path: &str| {
            Arc::new(StoredRequest {
                request_id: format!("r{id}"),
                method: "GET".to_owned(),
                url: at(path),
                resource_type: "Fetch".to_owned(),
                status: Some(401),
                started_at: id as u64,
                ..StoredRequest::default()
            })
        };
        let words = ('a'..='z').flat_map(|a| ('a'..='c').map(move |b| format!("/{a}{b}x")));
        let guesses: Vec<String> = words.take(ADDRESSES + 5).collect();
        let mut rows: Vec<_> = guesses
            .iter()
            .enumerate()
            .map(|(id, path)| row(id, path))
            .collect();
        // The search guessed one that a page calls too, before it did.
        rows.extend([row(900, &guesses[3]), row(901, "/desk/people")]);
        let fetch = |(id, path): (usize, &String)| PageFetch {
            url: at(path),
            from: id as u64,
            until: id as u64,
        };
        let fetches: Vec<PageFetch> = guesses.iter().enumerate().map(fetch).collect();
        let asked = refused_in(&rows, &fetches);
        let paths: Vec<&str> = asked.iter().map(Url::path).collect();
        assert_eq!(paths[..2], [guesses[3].as_str(), "/desk/people"]);
        assert_eq!((paths.len(), paths[2]), (ADDRESSES, guesses[0].as_str()));
    }
}
