//! The portal copy: the civil service portal of a made up Korean city. The server renders
//! every page and the scripts are served as they were written. A form or a small script
//! sends each call as a browser form does. A tool window looks up postal codes and a
//! screen keypad encrypts a PIN.

use std::{ops::Range, sync::LazyLock};

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    http::Request,
    site::{Call, Fail, Page, Route, Site, Static, fills},
};

/// The one account: id, password, name. Then the PIN that issues a certificate.
const DEMO: (&str, &str, &str) = ("gaondemo", "gaon2026!", "한가온");
const PIN: &str = "482915";

/// The cookie that signs a member in and the one session there is.
const COOKIE: &str = "PORTALSESSIONID";
const SESSION: &str = "7F3A9C21D5E84B06A1C7F2093E5D8B64";

/// How long a session lasts without a new call, in seconds.
const SESSION_SECONDS: u32 = 600;

/// The day of the portal. It stands still so that every run shows the same dates.
const TODAY: &str = "2026-12-01";

/// The public holidays from August 2026 on that fall on a weekday.
const HOLIDAYS: [&str; 7] = [
    "2026-08-17",
    "2026-09-24",
    "2026-09-25",
    "2026-10-05",
    "2026-10-09",
    "2026-12-25",
    "2027-01-01",
];

const HTML: &str = "text/html; charset=utf-8";
const EXCEL: &str = "application/vnd.ms-excel; charset=utf-8";

/// How many rows a list shows on one page.
const ROWS: usize = 10;

/// The states of an application that a person may still change or that ended it.
const RECEIVED: &str = "접수";
const CANCELED: &str = "취소";

/// The name of a department and its duties.
type Dept = (String, Vec<String>);

/// What the portal knows. Nothing in it ever changes.
#[derive(Deserialize)]
struct Content {
    menus: Vec<Menu>,
    notices: Vec<Notice>,
    gosi: Vec<Gosi>,
    minwon: Vec<Minwon>,
    /// The name of a bureau and its departments.
    bureaus: Vec<(String, Vec<Dept>)>,
    roads: Vec<Road>,
    certs: Vec<Cert>,
    /// Receipt number, place of the service counted from 1, state, text.
    applied: Vec<(String, usize, String, String)>,
}

#[derive(Deserialize)]
struct Menu {
    name: String,
    about: String,
    /// The name and the address of each page.
    pages: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct Notice {
    title: String,
    dept: String,
    date: String,
    hits: u64,
    text: String,
    period: String,
    place: String,
    files: usize,
}

/// A public announcement.
#[derive(Deserialize)]
struct Gosi {
    kind: String,
    title: String,
    dept: String,
    date: String,
    until: String,
    text: String,
}

/// A civil service that a citizen can apply for.
#[derive(Deserialize)]
struct Minwon {
    name: String,
    cate: String,
    dept: String,
    days: u32,
    fee: u64,
    online: bool,
    about: String,
    docs: String,
}

#[derive(Deserialize)]
struct Road {
    name: String,
    dong: String,
    zip: u32,
    /// How many postal codes the road has. Each one covers 16 numbers.
    codes: u32,
    /// The names of the first buildings. Most have none.
    buildings: Vec<String>,
}

#[derive(Deserialize)]
struct Cert {
    id: String,
    name: String,
    fee: u64,
    about: String,
}

static CONTENT: LazyLock<Content> = LazyLock::new(|| {
    let text = include_str!("../../../test-fixtures/api-scan-sites/portal/src/content.json");
    serde_json::from_str(text).expect("the content file is part of the binary")
});

/// A page or a piece of one as it lies in the folder of the site.
macro_rules! view {
    ($name:literal) => {
        include_str!(concat!(
            "../../../test-fixtures/api-scan-sites/portal/src/views/",
            $name,
            ".html"
        ))
    };
}

struct Application {
    number: String,
    /// The place of the service in the list.
    minwon: usize,
    state: String,
    text: String,
    /// Whether the member sent it. A visitor may apply as well.
    mine: bool,
}

impl Application {
    fn date(&self) -> String {
        date_of(&self.number)
    }

    fn due(&self) -> String {
        due(&self.date(), CONTENT.minwon[self.minwon].days)
    }
}

/// A certificate that was issued or waits for its fee.
struct Issued {
    number: String,
    cert: usize,
    purpose: String,
    copies: u64,
    paid: bool,
}

impl Issued {
    fn fee(&self) -> u64 {
        CONTENT.certs[self.cert].fee * self.copies
    }
}

/// The screen keypad that is open: what each key shows and the key of the cipher.
struct Keypad {
    id: String,
    key: Vec<u8>,
    keys: Vec<String>,
}

struct Member {
    phone: String,
    email: String,
    zip: String,
    address: String,
    detail: String,
    sms: bool,
}

/// Everything a run can change. Fresh data is the same for every run.
pub struct State {
    /// From the newest to the oldest.
    applications: Vec<Application>,
    issued: Vec<Issued>,
    keypad: Option<Keypad>,
    keypads: u32,
    member: Member,
    left: bool,
}

impl Default for State {
    fn default() -> Self {
        let applications = CONTENT
            .applied
            .iter()
            .map(|(number, place, state, text)| Application {
                number: number.clone(),
                minwon: place - 1,
                state: state.clone(),
                text: text.clone(),
                mine: true,
            })
            .collect();
        let issued = |number: &str, cert, purpose: &str, copies, paid| Issued {
            number: number.to_owned(),
            cert,
            purpose: purpose.to_owned(),
            copies,
            paid,
        };
        Self {
            applications,
            issued: vec![
                issued("C20261130-0093", 1, "금융기관 제출", 1, false),
                issued("C20261118-0041", 0, "회사 제출", 1, true),
                issued("C20260903-0127", 6, "관공서 제출", 2, true),
            ],
            keypad: None,
            keypads: 0,
            member: Member {
                phone: "010-0000-0000".to_owned(),
                email: "gaondemo@example.test".to_owned(),
                zip: "99102".to_owned(),
                address: "가온시 달빛동 가온로 24".to_owned(),
                detail: "302호".to_owned(),
                sms: true,
            },
            left: false,
        }
    }
}

/// The fields of an application form. The check and the submit take the same ones.
const APPLY: [(&str, &str); 10] = [
    ("minwonId", "string"),
    ("agreeYn", "string"),
    ("applcntNm", "string"),
    ("mbtlnum", "string"),
    ("emailAdres", "string"),
    ("zip", "string"),
    ("adres", "string"),
    ("detailAdres", "string"),
    ("rceptMthd", "string"),
    ("cn", "string"),
];

pub struct Portal;
impl Site for Portal {
    type State = State;
    const NAME: &'static str = "portal";
    const PORT: u16 = 8215;
    const FILES: &'static [Static] =
        include!("../../../test-fixtures/api-scan-sites/portal/files.rs");
    const PAGES: &'static [Page<State>] = &[
        Page::rendered("/", "/", home),
        Page::rendered("/main.do", "/main.do", home),
        Page::rendered(
            "/minwon/minwonList.do",
            "/minwon/minwonList.do",
            minwon_page,
        ),
        Page::rendered(
            "/minwon/minwonView.do",
            "/minwon/minwonView.do",
            minwon_view,
        ),
        Page::rendered("/minwon/applyAgree.do", "/minwon/applyAgree.do", agree_page),
        Page::rendered(
            "/minwon/applyResult.do",
            "/minwon/applyResult.do",
            result_page,
        ),
        Page::rendered("/cmm/zip/zipPopup.do", "/cmm/zip/zipPopup.do", |_, _| {
            Ok(popup("우편번호 찾기", view!("zipPopup")))
        }),
        Page::rendered("/bbs/noticeList.do", "/bbs/noticeList.do", |state, call| {
            Ok(notice_list(state, call))
        }),
        Page::rendered("/bbs/noticeView.do", "/bbs/noticeView.do", notice_view),
        Page::rendered("/bbs/gosiList.do", "/bbs/gosiList.do", |state, call| {
            Ok(inside(state, call, GOSI, "고시 공고", view!("gosiList")))
        }),
        Page::rendered("/bbs/gosiView.do", "/bbs/gosiView.do", gosi_view),
        Page::rendered("/org/orgChart.do", "/org/orgChart.do", |state, call| {
            Ok(inside(state, call, ORG, "조직도", view!("orgChart")))
        }),
        Page::rendered("/org/orgTreeFrame.do", "/org/orgTreeFrame.do", |_, _| {
            Ok(popup("조직도", view!("orgTree")))
        }),
        Page::rendered("/info/{menu}.do", "/info/faq.do", info),
        Page::rendered("/login/login.do", "/login/login.do", login_page),
        Page::rendered("/cert/certIssue.do", "/cert/certIssue.do", cert_page),
        Page::rendered("/cert/certView.do", "/cert/certView.do", cert_view),
        Page::rendered(
            "/mypage/myMinwonList.do",
            "/mypage/myMinwonList.do",
            my_page,
        ),
        Page::rendered("/mypage/myInfo.do", "/mypage/myInfo.do", my_info),
        Page::rendered(
            "/mypage/withdrawForm.do",
            "/mypage/withdrawForm.do",
            leave_page,
        ),
    ];
    const ROUTES: &'static [Route<State>] = &[
        form("/main/selectNewsTab.do", news_tab)
            .raw(HTML, "")
            .body(&[("tabSe", "string")]),
        form("/bbs/noticeList.do", |state, call| {
            Ok(json!(notice_list(state, call)))
        })
        .raw(HTML, "")
        .body(&[
            ("pageIndex", "string"),
            ("searchCnd", "string"),
            ("searchWrd", "string"),
        ]),
        form("/bbs/gosiListAjax.do", gosi_list)
            .raw(HTML, "")
            .body(&[
                ("pageIndex", "string"),
                ("gosiSe", "string"),
                ("searchWrd", "string"),
            ]),
        Route::get("/cmm/fileDown.do", file)
            .needs(&["atchFileId", "fileSn"])
            .raw("application/octet-stream", ""),
        form("/minwon/selectMinwonList.do", minwon_list).body(&[
            ("pageIndex", "string"),
            ("searchCate", "string"),
            ("searchWrd", "string"),
        ]),
        form("/minwon/excelDown.do", minwon_excel)
            .raw(EXCEL, "minwon_list.xls")
            .body(&[("searchCate", "string"), ("searchWrd", "string")]),
        form("/minwon/applyForm.do", apply_page)
            .raw(HTML, "")
            .body(&[
                ("minwonId", "string"),
                ("agreeYn1", "string"),
                ("agreeYn2", "string"),
            ]),
        form("/minwon/checkApply.do", check_apply).body(&APPLY),
        form("/minwon/insertApply.do", insert_apply).body(&APPLY),
        form("/cmm/zip/selectZipList.do", zip_list).body(&[
            ("keyword", "string"),
            ("currentPage", "string"),
            ("countPerPage", "string"),
        ]),
        form("/org/selectDeptList.do", dept_list).body(&[("upperDeptCd", "string")]),
        form("/org/selectEmpList.do", emp_list).body(&[("deptCd", "string")]),
        form("/login/loginProc.do", login).body(&[
            ("userId", "string"),
            ("userPw", "string"),
            ("returnUrl", "?string"),
        ]),
        form("/login/extendSession.do", extend)
            .for_user()
            .body(&[("autoYn", "string")]),
        form("/login/logout.do", logout).body(&[("reason", "?string")]),
        form("/cmm/keypad/selectKeypad.do", open_keypad)
            .for_user()
            .body(&[("padSe", "string")]),
        form("/cert/issueCert.do", issue).for_user().body(&[
            ("certSe", "string"),
            ("useSe", "string"),
            ("sbmsnNm", "?string"),
            ("copyCnt", "string"),
            ("keypadId", "string"),
            ("encPin", "string"),
        ]),
        form("/cert/payFee.do", pay)
            .for_user()
            .body(&[("issueNo", "string"), ("payMthdSe", "string")]),
        form("/mypage/selectMyMinwonList.do", my_list)
            .for_user()
            .body(&[
                ("pageIndex", "string"),
                ("searchBgnDe", "string"),
                ("searchEndDe", "string"),
                ("searchSttus", "string"),
            ]),
        form("/mypage/cancelMinwon.do", cancel)
            .for_user()
            .body(&[("rceptNo", "string")]),
        form("/mypage/updateMyInfo.do", save_info)
            .for_user()
            .body(&[
                ("mbtlnum", "string"),
                ("emailAdres", "string"),
                ("zip", "string"),
                ("adres", "string"),
                ("detailAdres", "string"),
                ("smsRecptnYn", "?string"),
            ]),
        form("/mypage/deleteMember.do", leave).for_user().body(&[
            ("reasonSe", "string"),
            ("userPw", "string"),
            ("agreeYn", "string"),
        ]),
        form("/mypage/cancelMinwonAll.do", cancel_all)
            .for_user()
            .body(&[("rceptNos", "string")]),
        form("/stat/minwonStatExcel.do", statistics)
            .raw(EXCEL, "minwon_stat.xls")
            .body(&[("searchYear", "string"), ("searchDept", "?string")]),
    ];
    const KEY: &'static str =
        include_str!("../../../test-fixtures/api-scan-sites/portal/ground-truth.json");
    const WALK: Option<&'static str> = Some(include_str!(
        "../../../test-fixtures/api-scan-sites/portal/walk.txt"
    ));

    fn caller(request: &Request) -> Option<Value> {
        (request.cookie(COOKIE)? == SESSION).then(|| json!({ "sub": DEMO.0, "role": "user" }))
    }

    fn sign_in(user: &str, password: &str) -> (&'static str, String, String, String) {
        (
            "POST",
            "/login/loginProc.do".to_owned(),
            "Content-Type: application/x-www-form-urlencoded\r\n".to_owned(),
            format!("userId={}&userPw={}", encode(user), encode(password)),
        )
    }

    fn credentials(_: &str, _: &str, _: (&str, &str, &str)) -> String {
        format!("Cookie: {COOKIE}={SESSION}\r\n")
    }
}

/// A call that a form or the script of a page sends.
const fn form(
    path: &'static str,
    handler: fn(&mut State, &mut Call<'_>) -> Answer,
) -> Route<State> {
    Route::post(path, handler).status(200)
}

type Answer = Result<Value, Fail>;
type Document = Result<String, Fail>;

// Helpers

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Percent escapes for anything that is no plain letter or digit.
fn encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

fn thousands(number: u64) -> String {
    let digits = number.to_string();
    let mut text = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

fn won(fee: u64) -> String {
    match fee {
        0 => "무료".to_owned(),
        fee => format!("{}원", thousands(fee)),
    }
}

/// A view with each `${name}` in it filled. The values are HTML already.
fn fill(view: &str, values: &[(&str, &str)]) -> String {
    let mut html = String::with_capacity(view.len() * 2);
    let mut rest = view;
    while let Some((before, after)) = rest.split_once("${") {
        let (name, after) = after.split_once('}').unwrap_or((after, ""));
        let value = values.iter().find(|(key, _)| *key == name);
        debug_assert!(value.is_some(), "nothing fills {name}");
        html.push_str(before);
        html.push_str(value.map_or("", |(_, value)| value));
        rest = after;
    }
    html.push_str(rest);
    html
}

/// The date in a number that starts with one: `20261127-000418`. A certificate has a
/// letter in front.
fn date_of(number: &str) -> String {
    let digits: String = number.chars().filter(char::is_ascii_digit).collect();
    let part = |range: Range<usize>| digits.get(range).unwrap_or("");
    format!("{}-{}-{}", part(0..4), part(4..6), part(6..8))
}

/// The day that comes `count` working days after a date.
fn due(date: &str, count: u32) -> String {
    let mut parts = date
        .split('-')
        .map(|part| part.parse::<usize>().unwrap_or(1));
    let mut next = || parts.next().unwrap_or(1);
    let (mut year, mut month, mut day) = (next(), next().clamp(1, 12), next());
    let mut date = date.to_owned();
    let mut left = count;
    while left > 0 {
        let leap = year.is_multiple_of(4);
        let length = match month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        day += 1;
        if day > length {
            (month, day) = (month + 1, 1);
        }
        if month > 12 {
            (year, month) = (year + 1, 1);
        }
        // The day of the week after Sakamoto: 0 is a Sunday.
        let shift = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4][month - 1];
        let around = year - usize::from(month < 3);
        let weekday = (around + around / 4 - around / 100 + around / 400 + shift + day) % 7;
        date = format!("{year}-{month:02}-{day:02}");
        if !matches!(weekday, 0 | 6) && !HOLIDAYS.contains(&date.as_str()) {
            left -= 1;
        }
    }
    date
}

/// One page of a list.
struct Cut<'a, T> {
    rows: &'a [T],
    page: usize,
    pages: usize,
    total: usize,
    size: usize,
}

impl<T> Cut<'_, T> {
    /// What the script of a page needs to draw the page numbers.
    fn info(&self) -> Value {
        json!({
            "currentPageNo": self.page,
            "recordCountPerPage": self.size,
            "totalRecordCount": self.total,
            "totalPageCount": self.pages,
        })
    }

    /// The rows with their numbers. The oldest row of the list has number 1.
    fn numbered(&self) -> impl Iterator<Item = (usize, &T)> {
        let first = self.total - (self.page - 1) * self.size;
        self.rows
            .iter()
            .enumerate()
            .map(move |(at, row)| (first - at, row))
    }

    /// The page numbers as HTML. A click calls the function `call` with the number.
    fn links(&self, call: &str) -> String {
        let link = |to: usize, text: &str, kind: &str| {
            format!(
                "<a href=\"#\" class=\"{kind}\" onclick=\"{call}({to}); return false;\">{text}</a>"
            )
        };
        let mut html = String::new();
        if self.page > 1 {
            html += &link(1, "처음", "dir first");
            html += &link(self.page - 1, "이전", "dir prev");
        }
        for number in 1..=self.pages {
            html += &match number == self.page {
                true => format!("<strong title=\"현재 페이지\">{number}</strong>"),
                false => link(number, &number.to_string(), "num"),
            };
        }
        if self.page < self.pages {
            html += &link(self.page + 1, "다음", "dir next");
            html += &link(self.pages, "마지막", "dir last");
        }
        html
    }
}

/// The page of `items` that a form field asks for.
fn cut<'a, T>(items: &'a [T], asked: &str, size: usize) -> Cut<'a, T> {
    let pages = items.len().div_ceil(size).max(1);
    let page = asked.parse::<usize>().unwrap_or(1).clamp(1, pages);
    let start = (page - 1) * size;
    Cut {
        rows: &items[start..(start + size).min(items.len())],
        page,
        pages,
        total: items.len(),
        size,
    }
}

/// The answer of a call that did something: the page shows its message.
fn done(message: &str) -> Value {
    json!({ "resultCode": "SUCCESS", "resultMsg": message })
}

/// The answer of a call that was understood and not carried out. It is a 200: the script
/// of the page reads `resultCode`.
fn refused(message: &str) -> Value {
    json!({ "resultCode": "FAIL", "resultMsg": message })
}

fn signed_in(state: &State, call: &Call<'_>) -> bool {
    call.user["sub"].is_string() && !state.left
}

/// Refuses the call of a member who left.
fn member(state: &State, call: &Call<'_>) -> Result<(), Fail> {
    match signed_in(state, call) {
        true => Ok(()),
        false => Err(Fail::new(401, "unauthenticated")),
    }
}

/// Sends a visitor to the login page and back after it.
fn members_only(state: &State, call: &mut Call<'_>) -> Result<(), Fail> {
    if signed_in(state, call) {
        return Ok(());
    }
    let login = login_address(call);
    Err(Fail::redirect(call, &login))
}

/// The login page with the way back to the page of a call.
fn login_address(call: &Call<'_>) -> String {
    match call.request.method.as_str() {
        // On the login page itself the way back stays what it was.
        "GET" if call.request.path == "/login/login.do" => format!(
            "/login/login.do?returnUrl={}",
            encode(&way_back(call.param("returnUrl").unwrap_or("")))
        ),
        "GET" => format!("/login/login.do?returnUrl={}", encode(&call.request.target)),
        _ => "/login/login.do".to_owned(),
    }
}

// The frame of the pages

const MINWON: &str = "/minwon/minwonList.do";
const NOTICES: &str = "/bbs/noticeList.do";
const GOSI: &str = "/bbs/gosiList.do";
const ORG: &str = "/org/orgChart.do";
const CERT: &str = "/cert/certIssue.do";

/// A whole document with the header and the footer of the portal.
fn document(state: &State, call: &Call<'_>, title: &str, kind: &str, body: &str) -> String {
    let signed = signed_in(state, call);
    let member = match signed {
        true => fill(view!("member"), &[("name", DEMO.2)]),
        false => format!("<a href=\"{}\">로그인</a>", login_address(call)),
    };
    // The last menu holds the pages of the footer.
    let menus = &CONTENT.menus[..CONTENT.menus.len() - 1];
    let links = |menu: &Menu| -> String {
        let row =
            |(name, path): &(String, String)| format!("<li><a href=\"{path}\">{name}</a></li>");
        menu.pages.iter().map(row).collect()
    };
    let gnb: String = menus
        .iter()
        .map(|menu| {
            format!(
                "\t\t\t<li><a href=\"{}\">{}</a><ul class=\"depth2\">{}</ul></li>\n",
                menu.pages[0].1,
                menu.name,
                links(menu)
            )
        })
        .collect();
    fill(
        view!("layout"),
        &[
            ("title", title),
            ("kind", kind),
            ("member", member.trim_end()),
            ("gnb", gnb.trim_end()),
            ("body", body),
            ("session", if signed { view!("session") } else { "" }),
        ],
    )
}

/// A page inside the portal. `path` is the page of the menu it belongs to.
fn inside(state: &State, call: &Call<'_>, path: &str, title: &str, content: &str) -> String {
    let holds = |menu: &&Menu| menu.pages.iter().any(|page| page.1 == path);
    let menu = CONTENT
        .menus
        .iter()
        .find(holds)
        .unwrap_or(&CONTENT.menus[0]);
    let lnb: String = menu
        .pages
        .iter()
        .map(|(name, address)| {
            let on = if address == path { " class=\"on\"" } else { "" };
            format!("\t\t\t<li{on}><a href=\"{address}\">{name}</a></li>\n")
        })
        .collect();
    let page = menu.pages.iter().find(|page| page.1 == path);
    let body = fill(
        view!("sub"),
        &[
            ("menu", &menu.name),
            ("about", &menu.about),
            ("lnb", lnb.trim_end()),
            ("page", page.map_or("", |page| &page.0)),
            ("title", title),
            ("content", content),
        ],
    );
    document(state, call, title, "sub", &body)
}

/// The document of a window or a frame of its own.
fn popup(title: &str, content: &str) -> String {
    fill(view!("popup"), &[("title", title), ("content", content)])
}

/// What a page says when it has nothing to show and where a click leads.
fn message(text: &str, href: &str, label: &str) -> String {
    let values = [("message", text), ("href", href), ("label", label)];
    fill(view!("message"), &values)
}

// The first page

fn home(state: &mut State, call: &mut Call<'_>) -> Document {
    let box_of = match signed_in(state, call) {
        true => {
            let open = state.applications.iter().filter(|one| is_open(one)).count();
            fill(
                view!("mainMember"),
                &[
                    ("name", DEMO.2),
                    ("open", &open.to_string()),
                    ("issued", &state.issued.len().to_string()),
                ],
            )
        }
        false => view!("mainLogin").to_owned(),
    };
    let often: String = [1, 8, 37, 38, 9, 15, 36, 47]
        .iter()
        .map(|place| {
            let one = &CONTENT.minwon[place - 1];
            format!(
                "\t\t\t<li><a href=\"/minwon/minwonView.do?minwonId={}\"><b>{}</b><span>{}</span></a></li>\n",
                minwon_id(place - 1),
                one.name,
                one.dept
            )
        })
        .collect();
    let body = fill(
        view!("main"),
        &[
            ("loginBox", box_of.trim_end()),
            ("news", &news("NOTICE")),
            ("often", often.trim_end()),
        ],
    );
    Ok(document(state, call, "홈", "home", &body))
}

/// The newest rows of one tab of the first page.
fn news(tab: &str) -> String {
    let line = |href: String, title: &str, date: &str| {
        format!("<li><a href=\"{href}\">{title}</a><span>{date}</span></li>")
    };
    let gosi = |jobs: bool| -> String {
        let rows = CONTENT.gosi.iter().enumerate();
        rows.filter(|(_, one)| !jobs || one.kind == "채용")
            .take(6)
            .map(|(at, one)| line(gosi_address(at), &one.title, &one.date))
            .collect()
    };
    let (rows, more) = match tab {
        "GOSI" => (gosi(false), GOSI),
        "JOB" => (gosi(true), GOSI),
        _ => {
            let rows = CONTENT.notices.iter().enumerate().take(6);
            let rows = rows.map(|(at, one)| line(notice_address(at), &one.title, &one.date));
            (rows.collect(), NOTICES)
        }
    };
    format!(
        "<div class=\"newsList\"><ul>{rows}</ul><p class=\"more\"><a href=\"{more}\">더 보기</a></p></div>"
    )
}

fn news_tab(_: &mut State, call: &mut Call<'_>) -> Answer {
    Ok(json!(news(call.text("tabSe"))))
}

// Notices and announcements

/// The number of a row that counts down to `first` for the oldest one.
fn number_of(at: usize, count: usize, first: usize) -> usize {
    first + count - 1 - at
}

/// The place of the row that a query parameter numbers.
fn place_of(call: &Call<'_>, name: &str, count: usize, first: usize) -> Option<usize> {
    let number = call.param(name)?.parse::<usize>().ok()?;
    let at = (first + count).checked_sub(number.checked_add(1)?)?;
    (at < count).then_some(at)
}

const FIRST_NOTICE: usize = 1_001;
const FIRST_GOSI: usize = 501;

fn notice_number(at: usize) -> usize {
    number_of(at, CONTENT.notices.len(), FIRST_NOTICE)
}

fn notice_address(at: usize) -> String {
    format!("/bbs/noticeView.do?nttId={}", notice_number(at))
}

fn gosi_address(at: usize) -> String {
    let number = number_of(at, CONTENT.gosi.len(), FIRST_GOSI);
    format!("/bbs/gosiView.do?gosiNo={number}")
}

/// The list of notices as a whole page. The form of the page posts to the address of the
/// page and gets it again with other rows.
fn notice_list(state: &mut State, call: &mut Call<'_>) -> String {
    let (by, word) = (call.text("searchCnd"), call.text("searchWrd").trim());
    let found: Vec<(usize, &Notice)> = CONTENT
        .notices
        .iter()
        .enumerate()
        .filter(|(_, one)| match by {
            "2" => one.dept.contains(word),
            _ => one.title.contains(word),
        })
        .collect();
    let list = cut(&found, call.text("pageIndex"), ROWS);
    let mut rows: String = list
        .numbered()
        .map(|(number, (at, one))| {
            let fresh = if one.date.as_str() >= "2026-11-30" { "<span class=\"new\">새 글</span>" } else { "" };
            let clip = if one.files > 0 { "<span class=\"clip\" title=\"첨부파일 있음\"></span>" } else { "" };
            format!(
                "\t\t\t\t<tr><td>{}</td><td class=\"tit\"><a href=\"{}\">{}</a>{fresh}</td><td>{}</td><td>{clip}</td><td>{}</td><td data-th=\"조회\">{}</td></tr>\n",
                number, notice_address(*at), one.title, one.dept, one.date, thousands(one.hits)
            )
        })
        .collect();
    if rows.is_empty() {
        rows = "<tr><td colspan=\"6\" class=\"nodata\">검색된 글이 없습니다.</td></tr>".to_owned();
    }
    let conditions: String = [("1", "제목"), ("2", "담당 부서")]
        .iter()
        .map(|(value, name)| {
            let on = if *value == by { " selected" } else { "" };
            format!("<option value=\"{value}\"{on}>{name}</option>")
        })
        .collect();
    let content = fill(
        view!("noticeList"),
        &[
            ("pageIndex", &list.page.to_string()),
            ("pages", &list.pages.to_string()),
            ("total", &thousands(list.total as u64)),
            ("conditions", &conditions),
            ("searchWrd", &escape(word)),
            ("rows", rows.trim_end()),
            ("paging", &list.links("fn_linkPage")),
        ],
    );
    inside(state, call, NOTICES, "공지사항", &content)
}

/// The board page of one row with its neighbours: the newer one and the older one.
fn board_view(
    state: &State,
    call: &Call<'_>,
    list: &str,
    values: &[(&str, &str)],
    around: [Option<(String, &str)>; 2],
) -> String {
    let around: String = ["다음 글", "이전 글"]
        .iter()
        .zip(around)
        .map(|(name, row)| {
            let link = row.map_or("글이 없습니다.".to_owned(), |(href, title)| {
                format!("<a href=\"{href}\">{title}</a>")
            });
            format!("<tr><th scope=\"row\">{name}</th><td>{link}</td></tr>")
        })
        .collect();
    let values = [values, &[("around", &around), ("list", list)]].concat();
    let title = if list == GOSI {
        "고시 공고"
    } else {
        "공지사항"
    };
    inside(state, call, list, title, &fill(view!("boardView"), &values))
}

/// A page for an address whose row is not there.
fn no_row(state: &State, call: &Call<'_>, list: &str, title: &str) -> String {
    let content = message("글이 없거나 삭제되었습니다.", list, "목록으로");
    inside(state, call, list, title, &content)
}

fn notice_view(state: &mut State, call: &mut Call<'_>) -> Document {
    let rows = &CONTENT.notices;
    let Some(at) = place_of(call, "nttId", rows.len(), FIRST_NOTICE) else {
        return Ok(no_row(state, call, NOTICES, "공지사항"));
    };
    let one = &rows[at];
    let files: String = (0..one.files)
        .map(|file| {
            format!(
                "<a href=\"#\" onclick=\"fn_downFile('{}', '{file}'); return false;\"><span class=\"clip\"></span> {}</a>",
                file_id(at),
                file_name(one, file)
            )
        })
        .collect();
    let files = if files.is_empty() { "없음" } else { &files };
    let line = |name: &str, value: &str| match value {
        "" => String::new(),
        value => format!("<li>{name}: {value}</li>"),
    };
    let more = format!(
        "\t\t\t\t<tr class=\"meta\"><th scope=\"row\">전화번호</th><td>{}</td><th scope=\"row\">조회</th><td>{}</td></tr>\n\t\t\t\t<tr><th scope=\"row\">첨부파일</th><td colspan=\"3\" class=\"files\">{files}</td></tr>",
        phone(&one.dept, 0),
        thousands(one.hits)
    );
    let text = format!(
        "<p>안녕하십니까. 가온시 {}입니다.</p><p>{}</p><ul>{}{}{}</ul>",
        one.dept,
        one.text,
        line("기간", &one.period),
        line("장소", &one.place),
        line("문의", &format!("{} {}", one.dept, phone(&one.dept, 0)))
    );
    let near = |at: usize| Some((notice_address(at), rows.get(at)?.title.as_str()));
    let values = [
        ("title", one.title.as_str()),
        ("dept", &one.dept),
        ("date", &one.date),
        ("more", &more),
        ("text", &text),
    ];
    let around = [at.checked_sub(1).and_then(near), near(at + 1)];
    Ok(board_view(state, call, NOTICES, &values, around))
}

fn file_id(at: usize) -> String {
    format!("FILE_{:015}", notice_number(at))
}

/// The name of an attachment. The first one is a sheet and the second one a table as text.
fn file_name(notice: &Notice, file: usize) -> String {
    let kind = if file == 0 { "xls" } else { "csv" };
    format!("붙임{} {}.{kind}", file + 1, notice.title)
}

fn file(_: &mut State, call: &mut Call<'_>) -> Answer {
    let asked = call.param("atchFileId").unwrap_or("");
    let file = call.param("fileSn").unwrap_or("").parse::<usize>();
    let found = CONTENT
        .notices
        .iter()
        .enumerate()
        .find(|(at, _)| file_id(*at) == asked);
    let (Some((at, notice)), Ok(file)) = (found, file) else {
        return Err(Fail::not_found(asked));
    };
    if file >= notice.files {
        return Err(Fail::not_found(asked));
    }
    let rows = [
        ("제목", &notice.title),
        ("담당 부서", &notice.dept),
        ("전화번호", &phone(&notice.dept, 0)),
        ("내용", &notice.text),
        ("기간", &notice.period),
        ("장소", &notice.place),
    ]
    .map(|(name, value)| vec![name.to_owned(), value.clone()]);
    let name = file_name(notice, file);
    let plain = format!("notice_{}_{file}", notice_number(at));
    call.set_header(
        "content-disposition",
        &format!(
            "attachment; filename=\"{plain}\"; filename*=UTF-8''{}",
            encode(&name)
        ),
    );
    Ok(json!(match file {
        0 => sheet(&notice.title, &["구분", "내용"], &rows),
        // The mark in front tells a spreadsheet that the text is UTF-8.
        _ => rows
            .iter()
            .fold("\u{feff}구분,내용\r\n".to_owned(), |text, row| {
                format!("{text}{},\"{}\"\r\n", row[0], row[1])
            }),
    }))
}

/// A table that a spreadsheet opens: HTML under the name of a sheet.
fn sheet(title: &str, heads: &[&str], rows: &[Vec<String>]) -> String {
    let line = |cells: String| format!("<tr>{cells}</tr>");
    let heads = heads.iter().map(|head| format!("<th>{head}</th>"));
    let rows = rows.iter().map(|row| {
        let cells = row.iter().map(|cell| format!("<td>{}</td>", escape(cell)));
        line(cells.collect())
    });
    format!(
        "<html><head><meta charset=\"utf-8\"></head><body><h3>{title}</h3><table border=\"1\">{}{}</table></body></html>",
        line(heads.collect()),
        rows.collect::<String>()
    )
}

/// The announcements as a piece of HTML with their page numbers.
fn gosi_list(_: &mut State, call: &mut Call<'_>) -> Answer {
    let (kind, word) = (call.text("gosiSe"), call.text("searchWrd").trim());
    let found: Vec<(usize, &Gosi)> = CONTENT
        .gosi
        .iter()
        .enumerate()
        .filter(|(_, one)| kind.is_empty() || one.kind == kind)
        .filter(|(_, one)| one.title.contains(word))
        .collect();
    let list = cut(&found, call.text("pageIndex"), ROWS);
    if list.total == 0 {
        return Ok(json!("<p class=\"nodata\">검색된 글이 없습니다.</p>"));
    }
    let rows: String = list
        .numbered()
        .map(|(number, (at, one))| {
            format!(
                "<tr><td>{number}</td><td><span class=\"se\">{}</span></td><td class=\"tit\"><a href=\"{}\">{}</a></td><td>{}</td><td data-th=\"등록일\">{}</td><td data-th=\"마감일\">{}</td></tr>",
                one.kind, gosi_address(*at), one.title, one.dept, one.date, one.until
            )
        })
        .collect();
    Ok(json!(format!(
        "<p class=\"total\">전체 <b>{}</b>건 <span>{} / {} 쪽</span></p>\
         <table class=\"list\"><caption class=\"blind\">고시 공고 목록</caption>\
         <colgroup><col class=\"c_no\"><col class=\"c_cate\"><col><col class=\"c_dept\"><col class=\"c_date\"><col class=\"c_date\"></colgroup>\
         <thead><tr><th scope=\"col\">번호</th><th scope=\"col\">구분</th><th scope=\"col\">제목</th><th scope=\"col\">담당 부서</th><th scope=\"col\">등록일</th><th scope=\"col\">마감일</th></tr></thead>\
         <tbody>{rows}</tbody></table><div class=\"paging\">{}</div>",
        list.total,
        list.page,
        list.pages,
        list.links("fn_gosiList")
    )))
}

fn gosi_view(state: &mut State, call: &mut Call<'_>) -> Document {
    let rows = &CONTENT.gosi;
    let Some(at) = place_of(call, "gosiNo", rows.len(), FIRST_GOSI) else {
        return Ok(no_row(state, call, GOSI, "고시 공고"));
    };
    let one = &rows[at];
    let more = format!(
        "\t\t\t\t<tr class=\"meta\"><th scope=\"row\">공고 번호</th><td>가온시 {} 제2026-{}호</td><th scope=\"row\">마감일</th><td>{}</td></tr>",
        one.kind,
        1_240 - at * 9,
        one.until
    );
    let until = match one.kind.as_str() {
        "채용" => "지원서는 마감일까지 담당 부서에 직접 또는 우편으로 제출해 주십시오.",
        "공고" => "신청이나 이의 제기는 마감일까지 하실 수 있습니다.",
        _ => "의견이 있으면 마감일까지 서면이나 전화로 알려 주십시오.",
    };
    let text = format!(
        "<p>{}</p><p>자세한 내용은 {}({})에서 안내합니다. {until}</p><p>{}</p><p><b>가온시장</b></p>",
        one.text,
        one.dept,
        phone(&one.dept, 0),
        one.date
    );
    let near = |at: usize| Some((gosi_address(at), rows.get(at)?.title.as_str()));
    let values = [
        ("title", one.title.as_str()),
        ("dept", &one.dept),
        ("date", &one.date),
        ("more", &more),
        ("text", &text),
    ];
    let around = [at.checked_sub(1).and_then(near), near(at + 1)];
    Ok(board_view(state, call, GOSI, &values, around))
}

// The services and an application for one

fn minwon_id(at: usize) -> String {
    format!("M{:03}", at + 1)
}

/// The place of a service in the list by its id.
fn minwon_at(id: &str) -> Option<usize> {
    (0..CONTENT.minwon.len()).find(|at| minwon_id(*at) == id)
}

fn minwon_page(state: &mut State, call: &mut Call<'_>) -> Document {
    let mut names: Vec<&str> = Vec::new();
    for one in &CONTENT.minwon {
        if !names.contains(&one.cate.as_str()) {
            names.push(&one.cate);
        }
    }
    let cates: String = names
        .iter()
        .map(|name| format!("\t\t\t\t<li><button type=\"button\" onclick=\"fn_cate(this, '{name}');\">{name}</button></li>\n"))
        .collect();
    let word = escape(call.param("searchWrd").unwrap_or(""));
    let values = [("cates", cates.trim_end()), ("searchWrd", &word)];
    let content = fill(view!("minwonList"), &values);
    Ok(inside(state, call, MINWON, "민원사무 찾기", &content))
}

/// The services of a kind whose name or text holds the word of a form.
fn minwon_found(call: &Call<'_>) -> Vec<(usize, &'static Minwon)> {
    let (cate, word) = (call.text("searchCate"), call.text("searchWrd").trim());
    CONTENT
        .minwon
        .iter()
        .enumerate()
        .filter(|(_, one)| cate.is_empty() || one.cate == cate)
        .filter(|(_, one)| one.name.contains(word) || one.about.contains(word))
        .collect()
}

fn minwon_list(_: &mut State, call: &mut Call<'_>) -> Answer {
    let found = minwon_found(call);
    let list = cut(&found, call.text("pageIndex"), ROWS);
    let rows = list.rows.iter().map(|(at, one)| {
        json!({
            "minwonId": minwon_id(*at), "minwonNm": one.name, "cateNm": one.cate,
            "deptNm": one.dept, "prcsDaycnt": one.days, "fee": one.fee,
            "onlineYn": if one.online { "Y" } else { "N" },
        })
    });
    Ok(json!({ "resultList": rows.collect::<Vec<_>>(), "paginationInfo": list.info() }))
}

/// How a person applies for a service.
fn way(service: &Minwon) -> &'static str {
    match service.online {
        true => "온라인이나 방문 또는 우편",
        false => "시청 1층 민원실 방문",
    }
}

fn minwon_excel(_: &mut State, call: &mut Call<'_>) -> Answer {
    let rows: Vec<Vec<String>> = minwon_found(call)
        .iter()
        .map(|(_, one)| {
            vec![
                one.name.clone(),
                one.cate.clone(),
                one.dept.clone(),
                format!("{}일", one.days),
                won(one.fee),
                way(one).to_owned(),
            ]
        })
        .collect();
    let heads = [
        "민원명",
        "분야",
        "담당 부서",
        "처리 기간",
        "수수료",
        "신청 방법",
    ];
    Ok(json!(sheet("가온시 민원사무 목록", &heads, &rows)))
}

/// The numbers of a year by department. No page shows them any more.
fn statistics(_: &mut State, call: &mut Call<'_>) -> Answer {
    let year = call.text("searchYear");
    let wanted = call.text("searchDept");
    let rows: Vec<Vec<String>> = departments()
        .filter(|(_, name, _)| wanted.is_empty() || *name == wanted)
        .map(|(_, name, _)| {
            let seed = digest(&format!("{year}{name}"));
            let taken = 400 + u64::from(seed[0]) * 11;
            let finished = taken - u64::from(seed[1]) / 4;
            vec![name.to_owned(), thousands(taken), thousands(finished)]
        })
        .collect();
    let title = format!("{}년 부서별 민원 처리 통계", escape(year));
    Ok(json!(sheet(&title, &["부서", "접수", "완료"], &rows)))
}

fn no_minwon(state: &State, call: &Call<'_>) -> String {
    let content = message(
        "해당 민원을 찾을 수 없습니다. 목록에서 다시 선택해 주십시오.",
        MINWON,
        "민원사무 찾기",
    );
    inside(state, call, MINWON, "민원사무 안내", &content)
}

fn minwon_view(state: &mut State, call: &mut Call<'_>) -> Document {
    let Some(at) = call.param("minwonId").and_then(minwon_at) else {
        return Ok(no_minwon(state, call));
    };
    let one = &CONTENT.minwon[at];
    let apply = match one.online {
        true => format!(
            "<a href=\"/minwon/applyAgree.do?minwonId={}\" class=\"btn blue\">온라인 신청</a>",
            minwon_id(at)
        ),
        false => String::new(),
    };
    let content = fill(
        view!("minwonView"),
        &[
            ("title", &one.name),
            ("about", &one.about),
            ("cate", &one.cate),
            ("dept", &one.dept),
            ("tel", &phone(&one.dept, 0)),
            ("days", &one.days.to_string()),
            ("fee", &won(one.fee)),
            ("docs", &one.docs),
            ("way", way(one)),
            ("apply", &apply),
        ],
    );
    Ok(inside(state, call, MINWON, &one.name, &content))
}

/// The four steps of an application with the one a person is on.
fn steps(on: usize) -> String {
    let mark = |step: usize| if step == on { " class=\"on\"" } else { "" };
    let values = [
        ("on1", mark(1)),
        ("on2", mark(2)),
        ("on3", mark(3)),
        ("on4", mark(4)),
    ];
    fill(view!("steps"), &values).trim_end().to_owned()
}

/// The service a person can apply for on the page.
fn online(id: &str) -> Option<(usize, &'static Minwon)> {
    let at = minwon_at(id)?;
    let one = &CONTENT.minwon[at];
    one.online.then_some((at, one))
}

fn agree_page(state: &mut State, call: &mut Call<'_>) -> Document {
    let Some((at, one)) = call.param("minwonId").and_then(online) else {
        return Ok(no_minwon(state, call));
    };
    let content = fill(
        view!("applyAgree"),
        &[
            ("steps", &steps(1)),
            ("name", &one.name),
            ("minwonId", &minwon_id(at)),
        ],
    );
    Ok(inside(state, call, MINWON, "민원 신청", &content))
}

/// The second step as the answer to the form of the first one. A member finds the fields
/// filled in.
fn apply_page(state: &mut State, call: &mut Call<'_>) -> Answer {
    let agreed = call.text("agreeYn1") == "Y" && call.text("agreeYn2") == "Y";
    let Some((at, one)) = online(call.text("minwonId")).filter(|_| agreed) else {
        return Ok(json!(no_minwon(state, call)));
    };
    let member = signed_in(state, call).then_some(&state.member);
    let of = |field: fn(&Member) -> &String| member.map_or(String::new(), |one| escape(field(one)));
    let content = fill(
        view!("applyForm"),
        &[
            ("steps", &steps(2)),
            ("name", &one.name),
            ("minwonId", &minwon_id(at)),
            ("applcntNm", if member.is_some() { DEMO.2 } else { "" }),
            ("mbtlnum", &of(|one| &one.phone)),
            ("emailAdres", &of(|one| &one.email)),
            ("zip", &of(|one| &one.zip)),
            ("adres", &of(|one| &one.address)),
            ("detailAdres", &of(|one| &one.detail)),
        ],
    );
    Ok(json!(inside(state, call, MINWON, "민원 신청", &content)))
}

/// Whether a text is a mobile number like `010-0000-0000`.
fn is_mobile(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    matches!(parts[..], [first, middle, last]
        if first.len() == 3 && first.starts_with("01") && matches!(middle.len(), 3 | 4)
            && last.len() == 4 && parts.iter().all(|part| digits(part)))
}

fn is_email(text: &str) -> bool {
    text.split_once('@')
        .is_some_and(|(name, host)| !name.is_empty() && host.contains('.'))
}

/// What is wrong with the fields of an application: a field and what the page says to it.
fn faults(call: &Call<'_>) -> Vec<(&'static str, &'static str)> {
    let mut faults = Vec::new();
    let mut check = |good: bool, field: &'static str, says: &'static str| {
        if !good {
            faults.push((field, says));
        }
    };
    let length = |field: &str| call.text(field).trim().chars().count();
    check(
        length("applcntNm") >= 2,
        "applcntNm",
        "이름을 두 글자 이상 입력해 주십시오.",
    );
    check(
        is_mobile(call.text("mbtlnum")),
        "mbtlnum",
        "휴대전화 번호를 010-0000-0000 형식으로 입력해 주십시오.",
    );
    let email = call.text("emailAdres");
    check(
        email.is_empty() || is_email(email),
        "emailAdres",
        "전자우편 주소가 올바르지 않습니다.",
    );
    check(
        length("zip") == 5 && length("adres") > 0,
        "zip",
        "우편번호 찾기를 눌러 주소를 선택해 주십시오.",
    );
    check(
        length("cn") >= 5,
        "cn",
        "신청 내용을 다섯 글자 이상 적어 주십시오.",
    );
    check(
        online(call.text("minwonId")).is_some()
            && call.text("agreeYn") == "Y"
            && matches!(call.text("rceptMthd"), "온라인" | "우편" | "방문"),
        "cn",
        "신청할 수 없는 민원입니다. 처음부터 다시 신청해 주십시오.",
    );
    faults
}

fn check_apply(_: &mut State, call: &mut Call<'_>) -> Answer {
    let faults = faults(call);
    let Some((_, one)) = online(call.text("minwonId")).filter(|_| faults.is_empty()) else {
        let errors = faults
            .iter()
            .map(|(field, says)| json!({ "field": field, "message": says }));
        return Ok(json!({ "resultCode": "FAIL", "errors": errors.collect::<Vec<_>>() }));
    };
    Ok(json!({
        "resultCode": "SUCCESS", "deptNm": one.dept, "fee": one.fee,
        "prcsPrearngeDe": due(TODAY, one.days),
    }))
}

/// The submit. It leads to the page with the receipt number.
fn insert_apply(state: &mut State, call: &mut Call<'_>) -> Answer {
    let id = call.text("minwonId").to_owned();
    let Some((at, _)) = online(&id).filter(|_| faults(call).is_empty()) else {
        let back = format!("/minwon/applyAgree.do?minwonId={}", encode(&id));
        return Err(Fail::redirect(call, &back));
    };
    let today = TODAY.replace('-', "");
    let sent = state.applications.len() - CONTENT.applied.len();
    let number = format!("{today}-{:06}", 512 + sent);
    state.applications.insert(
        0,
        Application {
            number: number.clone(),
            minwon: at,
            state: RECEIVED.to_owned(),
            text: call.text("cn").trim().to_owned(),
            mine: signed_in(state, call),
        },
    );
    let result = format!("/minwon/applyResult.do?rceptNo={number}");
    Err(Fail::redirect(call, &result))
}

fn result_page(state: &mut State, call: &mut Call<'_>) -> Document {
    let asked = call.param("rceptNo").unwrap_or("");
    let Some(sent) = state.applications.iter().find(|one| one.number == asked) else {
        let content = message("접수 번호를 찾을 수 없습니다.", MINWON, "민원사무 찾기");
        return Ok(inside(state, call, MINWON, "민원 신청", &content));
    };
    let one = &CONTENT.minwon[sent.minwon];
    // Only a member finds the application in a list of his own.
    let mine = match sent.mine {
        true => "<a href=\"/mypage/myMinwonList.do\" class=\"btn blue\">신청 내역 보기</a> ",
        false => "",
    };
    let content = fill(
        view!("applyResult"),
        &[
            ("steps", &steps(4)),
            ("rceptNo", &sent.number),
            ("name", &one.name),
            ("date", &sent.date()),
            ("dept", &one.dept),
            ("tel", &phone(&one.dept, 0)),
            ("due", &sent.due()),
            ("mine", mine),
        ],
    );
    Ok(inside(state, call, MINWON, "민원 신청", &content))
}

// Postal codes and departments

fn zip_list(_: &mut State, call: &mut Call<'_>) -> Answer {
    let words: Vec<&str> = call.text("keyword").split_whitespace().collect();
    let rows: Vec<Value> = CONTENT
        .roads
        .iter()
        .flat_map(|road| (1..=road.codes * 16).map(move |number| (road, number)))
        .filter_map(|(road, number)| {
            let building = road.buildings.get(number as usize - 1);
            let building = building.map_or("", String::as_str);
            let fits = |word: &&str| match word.parse::<u32>() {
                Ok(wanted) => wanted == number,
                Err(_) => ["가온시", &road.name, &road.dong, building]
                    .iter()
                    .any(|text| text.contains(*word)),
            };
            if words.is_empty() || !words.iter().all(fits) {
                return None;
            }
            let mut address = format!("가온시 {} {} {number}", road.dong, road.name);
            if !building.is_empty() {
                address += &format!(" ({building})");
            }
            Some(json!({ "zip": (road.zip + (number - 1) / 16).to_string(), "rnAdres": address }))
        })
        .collect();
    let size = call.text("countPerPage").parse::<usize>().unwrap_or(ROWS);
    let list = cut(&rows, call.text("currentPage"), size.clamp(1, 50));
    Ok(json!({ "resultList": list.rows, "paginationInfo": list.info() }))
}

/// Every department with its code and its duties.
fn departments() -> impl Iterator<Item = (String, &'static str, &'static [String])> {
    let bureaus = CONTENT.bureaus.iter().enumerate();
    bureaus.flat_map(|(at, (_, rows))| {
        rows.iter().enumerate().map(move |(n, (name, duties))| {
            let code = format!("{:02}{:02}", at + 1, n + 1);
            (code, name.as_str(), duties.as_slice())
        })
    })
}

/// The phone number of a seat in a department. Seat 0 is its head.
fn phone(dept: &str, seat: usize) -> String {
    let at = departments().position(|(_, name, _)| name == dept);
    format!("000-0000-{}", 2_110 + at.unwrap_or(0) * 10 + seat)
}

/// The departments below another one. `0000` is the city hall.
fn dept_list(_: &mut State, call: &mut Call<'_>) -> Answer {
    let above = call.text("upperDeptCd");
    let row = |code: String, name: &str, children: usize| json!({ "deptCd": code, "deptNm": name, "childCnt": children });
    let rows: Vec<Value> = match above {
        "0000" => {
            let bureaus = CONTENT.bureaus.iter().enumerate();
            bureaus
                .map(|(at, (name, rows))| row(format!("{:02}00", at + 1), name, rows.len()))
                .collect()
        }
        _ => departments()
            .filter(|(code, ..)| format!("{}00", &code[..2]) == above)
            .map(|(code, name, _)| row(code, name, 0))
            .collect(),
    };
    Ok(json!({ "resultList": rows }))
}

fn emp_list(_: &mut State, call: &mut Call<'_>) -> Answer {
    const NAMES: [&str; 9] = ["김", "이", "박", "최", "정", "윤", "장", "임", "한"];
    let asked = call.text("deptCd");
    let Some((at, (_, dept, duties))) = departments()
        .enumerate()
        .find(|(_, (code, ..))| code == asked)
    else {
        return Ok(json!({ "resultList": [] }));
    };
    let seat = |seat: usize, position: &str, duty: &str| {
        let name = NAMES[(at * 5 + seat * 2) % NAMES.len()];
        json!({
            "ofcpsNm": position, "emplyrNm": format!("{name}○○"), "chrgJob": duty,
            "offmTelno": phone(dept, seat),
        })
    };
    let mut rows = vec![seat(0, "과장", &format!("{dept} 업무 총괄"))];
    rows.extend(duties.iter().enumerate().map(|(n, duty)| {
        let position = if n % 2 == 0 { "팀장" } else { "주무관" };
        seat(n + 1, position, duty)
    }));
    Ok(json!({ "resultList": rows }))
}

/// The pages of the footer and the guides. They hold text and call nothing.
fn info(state: &mut State, call: &mut Call<'_>) -> Document {
    let sitemap: String = CONTENT
        .menus
        .iter()
        .map(|menu| {
            let links = menu.pages.iter();
            let links = links.map(|(name, path)| format!("<a href=\"{path}\">{name}</a>"));
            format!(
                "<div><h3>{}</h3>{}</div>",
                menu.name,
                links.collect::<String>()
            )
        })
        .collect();
    let sitemap = format!("<div class=\"sitemap\">{sitemap}</div>");
    let content = match call.path("menu") {
        "minwonGuide" => view!("info-minwonGuide"),
        "faq" => view!("info-faq"),
        "certGuide" => view!("info-certGuide"),
        "location" => view!("info-location"),
        "privacy" => view!("info-privacy"),
        "terms" => view!("info-terms"),
        "sitemap" => &sitemap,
        other => return Err(Fail::not_found(other)),
    };
    let path = call.request.path.as_str();
    let mut pages = CONTENT.menus.iter().flat_map(|menu| &menu.pages);
    let title = pages.find(|page| page.1 == path);
    let title = title.map_or("이용안내", |page| &page.0);
    Ok(inside(state, call, path, title, content))
}

// The session

/// The page that a login leads to. Only a page of the portal counts.
fn way_back(asked: &str) -> String {
    let path = asked.split('?').next().unwrap_or("");
    let plain = asked
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"/._-?=&%".contains(&byte));
    let known = Portal::PAGES.iter().any(|page| fills(page.path, path));
    match plain && known && path != "/login/login.do" {
        true => asked.to_owned(),
        false => "/main.do".to_owned(),
    }
}

fn login_page(state: &mut State, call: &mut Call<'_>) -> Document {
    let back = way_back(call.param("returnUrl").unwrap_or(""));
    if signed_in(state, call) {
        return Err(Fail::redirect(call, &back));
    }
    let says = match call.param("errorCode") {
        Some("1") => "아이디 또는 비밀번호가 맞지 않습니다.",
        Some("2") => "탈퇴한 회원입니다. 이 아이디로 로그인할 수 없습니다.",
        Some("3") => "10분 동안 사용하지 않아 자동으로 로그아웃되었습니다.",
        _ => "",
    };
    let error = match says {
        "" => String::new(),
        says => format!("<p class=\"error\" role=\"alert\">{says}</p>"),
    };
    let content = fill(
        view!("login"),
        &[
            ("returnUrl", &escape(&back)),
            ("error", &error),
            ("id", DEMO.0),
            ("password", DEMO.1),
            ("pin", PIN),
        ],
    );
    Ok(inside(state, call, "/login/login.do", "로그인", &content))
}

/// The login form. A refusal is a 401 that takes the browser back to the login page
/// where the reason stands.
fn login(state: &mut State, call: &mut Call<'_>) -> Answer {
    let back = way_back(call.text("returnUrl"));
    let refusal = match (call.text("userId"), call.text("userPw")) == (DEMO.0, DEMO.1) {
        false => Some((1, "아이디 또는 비밀번호가 맞지 않습니다.")),
        true if state.left => Some((2, "탈퇴한 회원입니다.")),
        true => None,
    };
    if let Some((code, says)) = refusal {
        let page = format!(
            "/login/login.do?errorCode={code}&returnUrl={}",
            encode(&back)
        );
        call.set_header("refresh", &format!("0; url={page}"));
        return Err(Fail {
            status: 401,
            body: refused(says),
        });
    }
    call.set_cookie(COOKIE, SESSION, true);
    Err(Fail::redirect(call, &back))
}

fn extend(state: &mut State, call: &mut Call<'_>) -> Answer {
    member(state, call)?;
    Ok(json!({ "resultCode": "SUCCESS", "remainSec": SESSION_SECONDS }))
}

fn logout(_: &mut State, call: &mut Call<'_>) -> Answer {
    call.set_cookie(COOKIE, "", true);
    let next = match call.text("reason") {
        "timeout" => "/login/login.do?errorCode=3",
        _ => "/main.do",
    };
    Err(Fail::redirect(call, next))
}

// Certificates

fn digest(text: &str) -> Vec<u8> {
    Sha256::digest(text.as_bytes()).to_vec()
}

/// RC4. The page encrypts a PIN with it and the same steps bring it back.
fn cipher(key: &[u8], text: &[u8]) -> Vec<u8> {
    let mut row: Vec<u8> = (0..=255).collect();
    let mut j = 0;
    for i in 0..256 {
        j = (j + usize::from(row[i]) + usize::from(key[i % key.len()])) % 256;
        row.swap(i, j);
    }
    let (mut i, mut j) = (0, 0);
    text.iter()
        .map(|byte| {
            i = (i + 1) % 256;
            j = (j + usize::from(row[i])) % 256;
            row.swap(i, j);
            byte ^ row[(usize::from(row[i]) + usize::from(row[j])) % 256]
        })
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    let pairs = (0..text.len()).step_by(2);
    pairs
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

/// A keypad with its digits in a new order. The order and the key hang on how many
/// keypads there were so that two runs see the same ones.
fn open_keypad(state: &mut State, call: &mut Call<'_>) -> Answer {
    member(state, call)?;
    state.keypads += 1;
    let id = format!("KP{:06}", state.keypads);
    let order = digest(&format!("order {id}"));
    let mut keys: Vec<String> = (0..10).map(|digit| digit.to_string()).collect();
    keys.extend([String::new(), String::new()]);
    for at in (1..keys.len()).rev() {
        keys.swap(at, usize::from(order[at]) % (at + 1));
    }
    let key = digest(&format!("key {id}"))[..16].to_vec();
    let answer = json!({ "keypadId": id, "keys": keys, "encKey": to_hex(&key) });
    state.keypad = Some(Keypad { id, key, keys });
    Ok(answer)
}

/// The digits behind an encrypted field: the id of the keypad and the places of the keys
/// that were pressed. A keypad is good for one try.
fn typed(state: &mut State, id: &str, encrypted: &str) -> Option<String> {
    let pad = state.keypad.take().filter(|pad| pad.id == id)?;
    let text = String::from_utf8(cipher(&pad.key, &from_hex(encrypted)?)).ok()?;
    let places = text.strip_prefix(&format!("{id}:"))?;
    (0..places.len())
        .step_by(2)
        .map(|at| pad.keys.get(places.get(at..at + 2)?.parse::<usize>().ok()?))
        .map(|key| key.map(String::as_str))
        .collect()
}

fn cert_page(state: &mut State, call: &mut Call<'_>) -> Document {
    members_only(state, call)?;
    let certs: String = CONTENT
        .certs
        .iter()
        .map(|one| {
            format!(
                "\t\t\t\t\t<tr><td><input type=\"radio\" id=\"cert_{0}\" name=\"certSe\" value=\"{0}\"></td><td class=\"tit\"><label for=\"cert_{0}\">{1}</label></td><td class=\"tit\">{2}</td><td class=\"num\">{3}</td></tr>\n",
                one.id, one.name, one.about, won(one.fee)
            )
        })
        .collect();
    let issued: String = state
        .issued
        .iter()
        .map(|one| {
            let name = &CONTENT.certs[one.cert].name;
            let (kind, says, button) = match one.paid {
                true => (3, "발급 완료", format!("fn_print('{}');\">출력", one.number)),
                false => (2, "납부 대기", format!("fn_openPay('{}', '{name}', {});\">수수료 납부", one.number, one.fee())),
            };
            format!(
                "\t\t\t\t<tr><td data-th=\"발급 번호\">{}</td><td class=\"tit\">{name}</td><td data-th=\"신청일\">{}</td><td class=\"num\" data-th=\"수수료\">{}</td><td><span class=\"state s{kind}\">{says}</span></td><td><button type=\"button\" class=\"btn sm\" onclick=\"{button}</button></td></tr>\n",
                one.number, date_of(&one.number), won(one.fee())
            )
        })
        .collect();
    let values = [
        ("certs", certs.trim_end()),
        ("issued", issued.trim_end()),
        ("pin", PIN),
    ];
    let content = fill(view!("certIssue"), &values);
    Ok(inside(state, call, CERT, "증명서 발급", &content))
}

fn issue(state: &mut State, call: &mut Call<'_>) -> Answer {
    member(state, call)?;
    match typed(state, call.text("keypadId"), call.text("encPin")) {
        None => {
            return Ok(refused(
                "키패드 사용 시간이 지났습니다. PIN을 다시 입력해 주십시오.",
            ));
        }
        Some(pin) if pin != PIN => return Ok(refused("발급 PIN이 맞지 않습니다.")),
        Some(_) => {}
    }
    let mut certs = CONTENT.certs.iter();
    let cert = certs.position(|one| one.id == call.text("certSe"));
    let copies = call.text("copyCnt").parse::<u64>().ok();
    let (Some(cert), Some(copies @ 1..=3)) = (cert, copies) else {
        return Ok(refused("증명서와 발급 부수를 다시 선택해 주십시오."));
    };
    // What a fresh portal starts with is not of today.
    let today = state.issued.len() - State::default().issued.len();
    let number = format!("C{}-{:04}", TODAY.replace('-', ""), 18 + today);
    let one = Issued {
        number: number.clone(),
        cert,
        purpose: call.text("useSe").to_owned(),
        copies,
        paid: CONTENT.certs[cert].fee == 0,
    };
    let answer = json!({
        "resultCode": "SUCCESS", "issueNo": number, "certNm": CONTENT.certs[cert].name,
        "fee": one.fee(),
    });
    state.issued.insert(0, one);
    Ok(answer)
}

fn pay(state: &mut State, call: &mut Call<'_>) -> Answer {
    member(state, call)?;
    if !matches!(call.text("payMthdSe"), "CARD" | "ACNT") {
        return Ok(refused("납부 방법을 선택해 주십시오."));
    }
    let number = call.text("issueNo");
    let mut open = state.issued.iter_mut();
    let Some(one) = open.find(|one| one.number == number && !one.paid) else {
        return Ok(refused("납부할 수수료가 없습니다."));
    };
    one.paid = true;
    Ok(done(&format!(
        "수수료 {}을 납부했습니다. 발급 내역에서 출력해 주십시오.",
        won(one.fee())
    )))
}

/// The certificate itself in a window of its own.
fn cert_view(state: &mut State, call: &mut Call<'_>) -> Document {
    members_only(state, call)?;
    let asked = call.param("issueNo").unwrap_or("");
    let mut paid = state.issued.iter().filter(|one| one.paid);
    let Some(one) = paid.find(|one| one.number == asked) else {
        let says = message("출력할 증명서가 없습니다.", CERT, "증명서 발급");
        return Ok(popup("증명서 출력", &says));
    };
    let cert = &CONTENT.certs[one.cert];
    let date = date_of(&one.number);
    let mut parts = date.split('-').map(|part| part.trim_start_matches('0'));
    let mut next = || parts.next().unwrap_or("");
    let date = format!("{}년 {}월 {}일", next(), next(), next());
    let address = format!("{} {}", state.member.address, state.member.detail);
    let content = fill(
        view!("certView"),
        &[
            ("issueNo", &one.number),
            ("name", &cert.name),
            ("user", DEMO.2),
            ("address", &escape(&address)),
            ("about", &cert.about),
            ("use", &escape(&one.purpose)),
            ("copies", &one.copies.to_string()),
            ("date", &date),
        ],
    );
    Ok(popup(&cert.name, &content))
}

// The pages of a member

const MY_LIST: &str = "/mypage/myMinwonList.do";
const MY_INFO: &str = "/mypage/myInfo.do";
const LEAVE: &str = "/mypage/withdrawForm.do";

/// Whether an application of the member still waits for its result.
fn is_open(one: &Application) -> bool {
    one.mine && matches!(one.state.as_str(), RECEIVED | "처리중")
}

fn my_page(state: &mut State, call: &mut Call<'_>) -> Document {
    members_only(state, call)?;
    let content = view!("myMinwonList");
    Ok(inside(state, call, MY_LIST, "민원 신청 내역", content))
}

fn my_list(state: &mut State, call: &mut Call<'_>) -> Answer {
    member(state, call)?;
    let (from, to) = (call.text("searchBgnDe"), call.text("searchEndDe"));
    let wanted = call.text("searchSttus");
    let found: Vec<&Application> = state
        .applications
        .iter()
        .filter(|one| one.mine && (wanted.is_empty() || one.state == wanted))
        .filter(|one| from.is_empty() || one.date().as_str() >= from)
        .filter(|one| to.is_empty() || one.date().as_str() <= to)
        .collect();
    let list = cut(&found, call.text("pageIndex"), ROWS);
    let rows = list.rows.iter().map(|one| {
        let service = &CONTENT.minwon[one.minwon];
        json!({
            "rceptNo": one.number, "minwonNm": service.name, "deptNm": service.dept,
            "telno": phone(&service.dept, 0), "rceptDe": one.date(),
            "prcsPrearngeDe": one.due(), "sttus": one.state, "cn": one.text,
        })
    });
    Ok(json!({ "resultList": rows.collect::<Vec<_>>(), "paginationInfo": list.info() }))
}

/// Cancels the applications with these numbers that nobody works on yet.
fn cancel_these(state: &mut State, numbers: &str) -> usize {
    let mut count = 0;
    for one in &mut state.applications {
        let named = numbers.split(',').any(|number| number == one.number);
        if named && one.mine && one.state == RECEIVED {
            one.state = CANCELED.to_owned();
            count += 1;
        }
    }
    count
}

fn cancel(state: &mut State, call: &mut Call<'_>) -> Answer {
    member(state, call)?;
    Ok(match cancel_these(state, call.text("rceptNo")) {
        0 => refused("이미 처리가 시작되어 취소할 수 없습니다."),
        _ => done("민원 신청을 취소했습니다."),
    })
}

fn cancel_all(state: &mut State, call: &mut Call<'_>) -> Answer {
    member(state, call)?;
    let count = cancel_these(state, call.text("rceptNos"));
    Ok(done(&format!("민원 {count}건을 취소했습니다.")))
}

fn my_info(state: &mut State, call: &mut Call<'_>) -> Document {
    members_only(state, call)?;
    let one = &state.member;
    let content = fill(
        view!("myInfo"),
        &[
            ("id", DEMO.0),
            ("name", DEMO.2),
            ("mbtlnum", &escape(&one.phone)),
            ("emailAdres", &escape(&one.email)),
            ("zip", &escape(&one.zip)),
            ("adres", &escape(&one.address)),
            ("detailAdres", &escape(&one.detail)),
            ("sms", if one.sms { " checked" } else { "" }),
        ],
    );
    Ok(inside(state, call, MY_INFO, "내 정보 관리", &content))
}

fn save_info(state: &mut State, call: &mut Call<'_>) -> Answer {
    member(state, call)?;
    let email = call.text("emailAdres");
    if !is_mobile(call.text("mbtlnum")) {
        return Ok(refused("휴대전화 번호가 올바르지 않습니다."));
    }
    if !email.is_empty() && !is_email(email) {
        return Ok(refused("전자우편 주소가 올바르지 않습니다."));
    }
    let field = |name: &str| call.text(name).trim().to_owned();
    state.member = Member {
        phone: field("mbtlnum"),
        email: field("emailAdres"),
        zip: field("zip"),
        address: field("adres"),
        detail: field("detailAdres"),
        sms: call.text("smsRecptnYn") == "Y",
    };
    Ok(done("내 정보를 저장했습니다."))
}

fn leave_page(state: &mut State, call: &mut Call<'_>) -> Document {
    members_only(state, call)?;
    let open = state.applications.iter().filter(|one| is_open(one)).count();
    let content = fill(view!("withdrawForm"), &[("open", &open.to_string())]);
    Ok(inside(state, call, LEAVE, "회원 탈퇴", &content))
}

fn leave(state: &mut State, call: &mut Call<'_>) -> Answer {
    member(state, call)?;
    if call.text("userPw") != DEMO.1 || call.text("agreeYn") != "Y" {
        return Ok(refused("비밀번호가 맞지 않습니다."));
    }
    state.left = true;
    call.set_cookie(COOKIE, "", true);
    Ok(done("탈퇴했습니다. 그동안 이용해 주셔서 고맙습니다."))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::{
        http::Response,
        site::testkit::{self, body},
        truth,
    };

    const FORM: &str = "Content-Type: application/x-www-form-urlencoded\r\n";

    fn cookie() -> String {
        Portal::credentials("", "", ("", "", ""))
    }

    /// A form sent to the portal by a visitor or by the member.
    fn post(state: &Mutex<State>, target: &str, signed: bool, text: &str) -> Response {
        let cookie = if signed { cookie() } else { String::new() };
        let headers = format!("{FORM}{cookie}");
        testkit::call::<Portal>(state, "POST", target, None, &headers, text)
    }

    fn get(state: &Mutex<State>, target: &str, signed: bool) -> Response {
        let cookie = if signed { cookie() } else { String::new() };
        testkit::call::<Portal>(state, "GET", target, None, &cookie, "")
    }

    fn html(answer: &Response) -> String {
        String::from_utf8_lossy(&answer.body).into_owned()
    }

    fn header<'a>(answer: &'a Response, name: &str) -> Option<&'a str> {
        let found = answer.headers.iter().find(|(key, _)| *key == name);
        found.map(|(_, value)| value.as_str())
    }

    #[test]
    fn the_key_agrees_with_the_copy() {
        truth::check::<Portal>(Portal::KEY).unwrap_or_else(|problems| panic!("{problems:#?}"));
    }

    #[test]
    fn a_wrong_password_is_a_401_that_leads_back_to_the_login_page() {
        let state = Mutex::new(State::default());
        let enter = |password: &str, back: &str| {
            let (_, target, _, form) = Portal::sign_in(DEMO.0, password);
            let form = format!("{form}&returnUrl={}", encode(back));
            post(&state, &target, false, &form)
        };
        let wrong = enter("nope", "/mypage/myInfo.do");
        assert_eq!(wrong.status, 401);
        assert_eq!(header(&wrong, "set-cookie"), None);
        let page = header(&wrong, "refresh").and_then(|text| text.strip_prefix("0; url="));
        let page = html(&get(&state, page.expect("a way back"), false));
        assert!(page.contains("아이디 또는 비밀번호가 맞지 않습니다."));
        assert!(page.contains("value=\"/mypage/myInfo.do\""));
        let right = enter(DEMO.1, "/mypage/myInfo.do");
        assert_eq!(right.status, 303);
        assert_eq!(header(&right, "location"), Some("/mypage/myInfo.do"));
        assert!(header(&right, "set-cookie").is_some_and(|cookie| cookie.ends_with("HttpOnly")));
        // Another site is no way back and neither is an address that only takes forms.
        for other in [
            "//other.test/",
            "https://other.test",
            "/minwon/applyForm.do",
        ] {
            assert_eq!(header(&enter(DEMO.1, other), "location"), Some("/main.do"));
        }
    }

    #[test]
    fn the_keypad_takes_one_try_and_only_the_right_pin() {
        let state = Mutex::new(State::default());
        let issue = |pin: &str, twice: bool| {
            let pad = body(&post(
                &state,
                "/cmm/keypad/selectKeypad.do",
                true,
                "padSe=PIN",
            ));
            let id = pad["keypadId"].as_str().expect("an id");
            let key = from_hex(pad["encKey"].as_str().expect("a key")).expect("hex");
            let keys = pad["keys"].as_array().expect("keys");
            let places = pin.chars().map(|digit| {
                let digit = json!(digit.to_string());
                let at = keys.iter().position(|key| *key == digit);
                format!("{:02}", at.expect("every digit has a key"))
            });
            let text = format!("{id}:{}", places.collect::<String>());
            let hidden = to_hex(&cipher(&key, text.as_bytes())).to_uppercase();
            assert!(!hidden.contains(pin));
            let form =
                format!("certSe=C02&useSe=a&sbmsnNm=&copyCnt=2&keypadId={id}&encPin={hidden}");
            let first = body(&post(&state, "/cert/issueCert.do", true, &form));
            match twice {
                true => body(&post(&state, "/cert/issueCert.do", true, &form)),
                false => first,
            }
        };
        assert_eq!(issue("111111", false)["resultCode"], "FAIL");
        assert_eq!(issue(PIN, true)["resultCode"], "FAIL");
        let good = issue(PIN, false);
        assert_eq!(
            (&good["resultCode"], &good["fee"]),
            (&json!("SUCCESS"), &json!(1_600))
        );
        // It can be printed once its fee is paid.
        let number = good["issueNo"].as_str().expect("a number");
        let paper = format!("/cert/certView.do?issueNo={number}");
        assert!(!html(&get(&state, &paper, true)).contains("위 사실을 확인합니다."));
        let fee = format!("issueNo={number}&payMthdSe=CARD");
        let paid = body(&post(&state, "/cert/payFee.do", true, &fee));
        assert_eq!(paid["resultCode"], "SUCCESS");
        assert!(html(&get(&state, &paper, true)).contains("위 사실을 확인합니다."));
        let again = body(&post(&state, "/cert/payFee.do", true, &fee));
        assert_eq!(again["resultCode"], "FAIL");
    }

    #[test]
    fn an_application_is_checked_then_gets_a_number_and_shows_up_until_it_is_canceled() {
        let state = Mutex::new(State::default());
        let count = |wanted: &str| {
            let form = format!(
                "pageIndex=1&searchBgnDe=&searchEndDe=&searchSttus={}",
                encode(wanted)
            );
            let list = body(&post(&state, "/mypage/selectMyMinwonList.do", true, &form));
            list["paginationInfo"]["totalRecordCount"]
                .as_u64()
                .expect("a count")
        };
        let form = |phone: &str| {
            format!(
                "minwonId=M036&agreeYn=Y&applcntNm={0}&mbtlnum={phone}&emailAdres=&zip=99101&adres={0}&detailAdres=&rceptMthd={1}&cn={0}{0}",
                encode("한가온"),
                encode("온라인")
            )
        };
        let wrong = body(&post(&state, "/minwon/checkApply.do", false, &form("0100")));
        assert_eq!(wrong["errors"][0]["field"], "mbtlnum");
        assert_eq!(wrong["errors"][1], Value::Null);
        let good = form("010-0000-0000");
        let checked = body(&post(&state, "/minwon/checkApply.do", false, &good));
        assert_eq!(checked["resultCode"], "SUCCESS");
        let (all, open) = (count(""), count(RECEIVED));
        let sent = post(&state, "/minwon/insertApply.do", true, &good);
        assert_eq!(sent.status, 303);
        let page = header(&sent, "location").expect("the page of the result");
        let number = page.split('=').next_back().expect("a number");
        assert!(html(&get(&state, page, false)).contains(number));
        assert_eq!((count(""), count(RECEIVED)), (all + 1, open + 1));
        let form = format!("rceptNo={number}");
        let canceled = body(&post(&state, "/mypage/cancelMinwon.do", true, &form));
        assert_eq!(canceled["resultCode"], "SUCCESS");
        assert_eq!((count(""), count(RECEIVED)), (all + 1, open));
        // A visitor gets a number too and the member does not see it.
        let other = post(&state, "/minwon/insertApply.do", false, &good);
        assert_eq!(other.status, 303);
        assert_eq!(count(""), all + 1);
    }

    #[test]
    fn the_same_list_goes_out_as_a_page_and_as_a_piece_of_one_and_as_json() {
        let state = Mutex::new(State::default());
        let kind = |answer: &Response| answer.content_type.clone();
        let form = "pageIndex=2&searchCnd=1&searchWrd=";
        let page = post(&state, "/bbs/noticeList.do", false, form);
        assert_eq!(kind(&page), HTML);
        assert!(html(&page).starts_with("<!DOCTYPE html>"));
        assert!(html(&page).contains("<td>27</td>"));
        let piece = post(
            &state,
            "/bbs/gosiListAjax.do",
            false,
            "pageIndex=2&gosiSe=&searchWrd=",
        );
        assert_eq!(kind(&piece), HTML);
        assert!(html(&piece).starts_with("<p class=\"total\">"));
        let form = "pageIndex=9&searchCate=&searchWrd=";
        let rows = body(&post(&state, "/minwon/selectMinwonList.do", false, form));
        assert_eq!(rows["paginationInfo"]["currentPageNo"], 5);
        assert_eq!(rows["resultList"].as_array().map(Vec::len), Some(9));
        // What a person types comes back as text.
        let word = format!(
            "pageIndex=1&searchCnd=1&searchWrd={}",
            encode("\"><script>")
        );
        let page = html(&post(&state, "/bbs/noticeList.do", false, &word));
        assert!(page.contains("&quot;&gt;&lt;script&gt;"));
    }

    #[test]
    fn a_due_day_skips_the_weekends_and_the_holidays_and_the_end_of_a_year() {
        assert_eq!(due("2026-12-01", 3), "2026-12-04");
        assert_eq!(due("2026-12-04", 1), "2026-12-07");
        assert_eq!(due("2026-12-24", 1), "2026-12-28");
        assert_eq!(due("2026-12-31", 2), "2027-01-05");
    }

    #[test]
    fn a_member_who_left_is_a_stranger() {
        let state = Mutex::new(State::default());
        let leave = |password: &str| {
            let form = format!("reasonSe=01&userPw={}&agreeYn=Y", encode(password));
            body(&post(&state, "/mypage/deleteMember.do", true, &form))["resultCode"].clone()
        };
        assert_eq!(leave("nope"), "FAIL");
        assert_eq!(get(&state, "/mypage/myInfo.do", true).status, 200);
        assert_eq!(leave(DEMO.1), "SUCCESS");
        assert_eq!(get(&state, "/mypage/myInfo.do", true).status, 303);
        let (_, target, _, form) = Portal::sign_in(DEMO.0, DEMO.1);
        assert_eq!(post(&state, &target, false, &form).status, 401);
    }
}
