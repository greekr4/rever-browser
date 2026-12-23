//! The academy copy: a school of short courses whose pages come from the server with
//! their data as JSON inside. The client takes over and gets each later page as a JSON
//! file under a build id. Forms post to the address of their own page with an action id.

use std::{collections::BTreeMap, sync::LazyLock};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    http::Request,
    site::{Call, Fail, Page, Route, Site, Static, cut},
};

/// The one account: email, password, name.
const DEMO: (&str, &str, &str) = ("demo@example.test", "demo-pass", "Robin Demo");

/// The cookie that signs a reader in and the one session there is.
const COOKIE: &str = "acd_session";
const SESSION: &str = "s_8Rk2vXq7LmT4cYw0NzPe5HbJ9dGfUa3S";

/// The action ids. A page calls a function of the server by its id.
const SUBSCRIBE: &str = "40c1f2a86b0d3e5597a4be21c60f7d83e9512ab6f4";
const ENROLL: &str = "406d9be3170c25f8a14b7ce0935df26a8817c4e05b";
const PROGRESS: &str = "4083e5b2c97d16fa4be02c88f3a7105d9d64e1b72c";
const MESSAGE: &str = "40e97a04c5b8f21d3360dfae7218bb9c054f6612ad";
const LOG_IN: &str = "40a3bc7e0f41d92865d7e13c90fa2be8475d06c91e";
const BUY: &str = "40b86d1f7e2a90c43c5512e8d0f94ba7635e0c81f9";
const PROFILE: &str = "402ce8f5a1973bd06e8f4d21b75c0a96de13478b5e";
const CLOSE: &str = "40f5d20ab98c4e7163a9cf0be4d87251c30b6a9f18";

/// The kind of an answer to an action: rows of a number and a JSON value.
const ROWS: &str = "text/x-component";

/// The newest month that a review can be from: November 2026.
const NOW: usize = 2026 * 12 + 10;

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// What the school teaches. Nothing in it ever changes.
#[derive(Deserialize)]
struct Content {
    topics: Vec<Topic>,
    teachers: Vec<Teacher>,
    reviews: Vec<Review>,
    courses: Vec<Course>,
}

#[derive(Deserialize)]
struct Topic {
    slug: String,
    name: String,
}

#[derive(Deserialize)]
struct Teacher {
    slug: String,
    name: String,
    craft: String,
    bio: Vec<String>,
}

#[derive(Deserialize)]
struct Review {
    name: String,
    stars: u32,
    text: String,
}

#[derive(Deserialize)]
struct Course {
    slug: String,
    title: String,
    line: String,
    topic: String,
    level: String,
    price: u32,
    teacher: String,
    learners: u32,
    /// How many reviews there are. The newest are `own` and the rest is from the shared list.
    reviews: usize,
    #[serde(default)]
    own: Vec<Review>,
    released: String,
    /// The day a course opens when that is still to come.
    opens: Option<String>,
    about: Vec<String>,
    learn: Vec<String>,
    lessons: Vec<Lesson>,
}

#[derive(Deserialize)]
struct Lesson {
    slug: String,
    title: String,
    line: String,
    minutes: usize,
    parts: Vec<String>,
    #[serde(default)]
    quiz: Vec<Value>,
}

static CONTENT: LazyLock<Content> = LazyLock::new(|| {
    serde_json::from_str(include_str!(
        "../../../test-fixtures/api-scan-sites/academy/src/content.json"
    ))
    .expect("the content of the school is readable")
});

impl Course {
    fn minutes(&self) -> usize {
        self.lessons.iter().map(|lesson| lesson.minutes).sum()
    }

    fn lesson(&self, slug: &str) -> Option<&Lesson> {
        self.lessons.iter().find(|lesson| lesson.slug == slug)
    }

    /// Whether anybody may read the lesson: the first one of a course that is open.
    fn free(&self, lesson: &Lesson) -> bool {
        self.opens.is_none() && self.lessons[0].slug == lesson.slug
    }
}

fn course(slug: &str) -> Option<&'static Course> {
    CONTENT.courses.iter().find(|course| course.slug == slug)
}

fn teacher(slug: &str) -> Option<&'static Teacher> {
    CONTENT.teachers.iter().find(|teacher| teacher.slug == slug)
}

/// How many parts of each lesson of a course a reader has read.
type Place = BTreeMap<String, usize>;

/// Everything a run can change. Fresh data is the same for every run.
pub struct State {
    /// The courses of the account in the order they were taken.
    places: Vec<(String, Place)>,
    name: String,
    about: String,
    goal: String,
    reminders: bool,
    subscribers: Vec<String>,
    messages: usize,
    closed: bool,
}

impl Default for State {
    fn default() -> Self {
        let place = |slug: &str, read: &[(&str, usize)]| {
            let read = read
                .iter()
                .map(|(lesson, parts)| ((*lesson).to_owned(), *parts));
            (slug.to_owned(), read.collect::<Place>())
        };
        Self {
            places: vec![
                place(
                    "bookbinding-by-hand",
                    &[("paper-and-grain", 4), ("folding-signatures", 2)],
                ),
                place("reading-music", &[("time-runs-right", 4)]),
                place(
                    "a-short-history-of-maps",
                    &[
                        ("maps-of-the-way", 4),
                        ("the-orange-problem", 4),
                        ("lines-of-height", 4),
                        ("your-own-door", 4),
                    ],
                ),
            ],
            name: DEMO.2.to_owned(),
            about: "I bind notebooks badly and want to bind them well.".to_owned(),
            goal: "60".to_owned(),
            reminders: true,
            subscribers: Vec::new(),
            messages: 0,
            closed: false,
        }
    }
}

impl State {
    fn place(&self, course: &str) -> Option<&Place> {
        self.places
            .iter()
            .find(|(slug, _)| slug == course)
            .map(|(_, place)| place)
    }
}

pub struct Academy;
impl Site for Academy {
    type State = State;
    const NAME: &'static str = "academy";
    const PORT: u16 = 8213;
    const FILES: &'static [Static] =
        include!("../../../test-fixtures/api-scan-sites/academy/files.rs");
    const PAGES: &'static [Page<State>] = &[
        Page::rendered("/", "/", |state, call| {
            page(state, call, "/", home, home_html)
        }),
        Page::rendered("/courses", "/courses", |state, call| {
            page(state, call, "/courses", catalog, catalog_html)
        }),
        Page::rendered(
            "/courses/{slug}",
            "/courses/bookbinding-by-hand",
            |state, call| page(state, call, "/courses/[slug]", course_props, course_html),
        ),
        Page::rendered(
            "/courses/{slug}/lessons/{lesson}",
            "/courses/bookbinding-by-hand/lessons/paper-and-grain",
            |state, call| {
                page(
                    state,
                    call,
                    "/courses/[slug]/lessons/[lesson]",
                    lesson_props,
                    lesson_html,
                )
            },
        ),
        Page::rendered(
            "/teachers/{slug}",
            "/teachers/ines-marrow",
            |state, call| page(state, call, "/teachers/[slug]", teacher_props, teacher_html),
        ),
        Page::rendered(
            "/checkout/{slug}",
            "/checkout/bread-and-time",
            |state, call| page(state, call, "/checkout/[slug]", checkout, checkout_html),
        ),
        Page::rendered("/learn", "/learn", |state, call| {
            page(state, call, "/learn", learn, learn_html)
        }),
        Page::rendered("/account", "/account", |state, call| {
            page(state, call, "/account", account, account_html)
        }),
        Page::rendered("/account/close", "/account/close", |state, call| {
            page(state, call, "/account/close", closing, closing_html)
        }),
        Page::rendered("/login", "/login", |state, call| {
            page(state, call, "/login", gate, gate_html)
        }),
    ];
    const ROUTES: &'static [Route<State>] = &[
        // The data of each page as the client router asks for it.
        Route::get("/_next/data/{build}/index.json", |state, call| {
            data(state, call, home)
        })
        .needs_header("x-nextjs-data"),
        Route::get("/_next/data/{build}/courses.json", |state, call| {
            data(state, call, catalog)
        })
        .needs_header("x-nextjs-data")
        .allows(&["topic", "level", "price", "sort", "page"]),
        Route::get("/_next/data/{build}/courses/{slug}.json", |state, call| {
            data(state, call, course_props)
        })
        .needs_header("x-nextjs-data")
        .allows(&["slug"]),
        Route::get(
            "/_next/data/{build}/courses/{slug}/lessons/{lesson}.json",
            |state, call| data(state, call, lesson_props),
        )
        .needs_header("x-nextjs-data")
        .allows(&["slug", "lesson"]),
        Route::get("/_next/data/{build}/teachers/{slug}.json", |state, call| {
            data(state, call, teacher_props)
        })
        .needs_header("x-nextjs-data")
        .allows(&["slug"]),
        Route::get("/_next/data/{build}/checkout/{slug}.json", |state, call| {
            data(state, call, checkout)
        })
        .for_user()
        .needs_header("x-nextjs-data")
        .allows(&["slug"]),
        Route::get("/_next/data/{build}/learn.json", |state, call| {
            data(state, call, learn)
        })
        .for_user()
        .needs_header("x-nextjs-data"),
        Route::get("/_next/data/{build}/account.json", |state, call| {
            data(state, call, account)
        })
        .for_user()
        .needs_header("x-nextjs-data"),
        // One action per page.
        action("/", subscribe).body(&[("1_email", "string"), ("0", "string")]),
        action("/courses/{slug}", enroll).for_user(),
        action("/courses/{slug}/lessons/{lesson}", save_progress).for_user(),
        action("/teachers/{slug}", write_to_teacher).body(&[
            ("1_name", "string"),
            ("1_email", "string"),
            ("1_message", "string"),
            ("0", "string"),
        ]),
        action("/login", log_in).allows(&["next"]).body(&[
            ("1_email", "string"),
            ("1_password", "string"),
            ("0", "string"),
        ]),
        action("/checkout/{slug}", buy).for_user().body(&[
            ("1_card", "string"),
            ("1_terms", "string"),
            ("1_gift", "?string"),
            ("0", "string"),
        ]),
        action("/account", update_profile).for_user().body(&[
            ("1_name", "string"),
            ("1_about", "string"),
            ("1_goal", "string"),
            ("1_reminders", "?string"),
            ("0", "string"),
        ]),
        action("/account/close", close_account)
            .for_user()
            .body(&[("1_email", "string"), ("0", "string")]),
        Route::get("/courses.json", |_, call| Ok(list(call)))
            .allows(&["topic", "level", "price", "sort", "page"]),
        Route::get("/courses/{slug}/reviews.json", reviews).allows(&["sort", "cursor"]),
        Route::get("/courses/{slug}/related.json", related),
        Route::get("/courses/{slug}/lessons/{lesson}/quiz.json", quiz),
        Route::get("/search.json", search).needs(&["q"]),
        Route::post("/api/logout", log_out).for_user().status(204),
        Route::get("/certificates/{slug}.pdf", certificate)
            .for_user()
            .raw("application/pdf", "certificate.pdf"),
        Route::get("/gifts/{code}.json", gift),
        Route::get("/studio/courses.json", studio).for_user(),
    ];
    const KEY: &'static str =
        include_str!("../../../test-fixtures/api-scan-sites/academy/ground-truth.json");
    const WALK: Option<&'static str> = Some(include_str!(
        "../../../test-fixtures/api-scan-sites/academy/walk.txt"
    ));

    fn caller(request: &Request) -> Option<Value> {
        (request.cookie(COOKIE)? == SESSION).then(|| json!({ "sub": DEMO.0, "role": "user" }))
    }

    fn sign_in(user: &str, password: &str) -> (&'static str, String, String, String) {
        let body = json!({ "1_email": user, "1_password": password, "0": "[\"$K1\"]" });
        let headers = format!("Next-Action: {LOG_IN}\r\n");
        ("POST", "/login".to_owned(), headers, body.to_string())
    }

    fn credentials(_: &str, _: &str, _: (&str, &str, &str)) -> String {
        format!("Cookie: {COOKIE}={SESSION}\r\n")
    }
}

/// A function of the server at the address of its page.
const fn action(
    path: &'static str,
    handler: fn(&mut State, &mut Call<'_>) -> Answer,
) -> Route<State> {
    Route::post(path, handler)
        .status(200)
        .needs_header("next-action")
        .raw(ROWS, "")
}

type Answer = Result<Value, Fail>;

/// Where a page sends the browser when it has nothing to show.
enum Turn {
    Lost,
    To(String),
}

/// The data of a page.
type Props = fn(&State, &Call<'_>) -> Result<Value, Turn>;

/// The title of a page and what stands between its header and its footer.
type Body = fn(&Value) -> (String, String);

fn refuse(status: u16, code: &str, message: &str) -> Fail {
    Fail {
        status,
        body: json!({ "error": code, "message": message }),
    }
}

/// The account of a call. An account that was closed is nobody.
fn signed_in(state: &State, call: &Call<'_>) -> bool {
    call.user["sub"].is_string() && !state.closed
}

fn viewer(state: &State, call: &Call<'_>) -> Value {
    match signed_in(state, call) {
        true => json!({ "name": state.name, "email": DEMO.0 }),
        false => Value::Null,
    }
}

/// Sends a reader without an account to the login page and back after it.
fn members_only(state: &State, call: &Call<'_>) -> Result<(), Turn> {
    match signed_in(state, call) {
        true => Ok(()),
        false => Err(Turn::To(format!("/login?next={}", call.request.path))),
    }
}

/// The answer to the client router: what the document of the page holds as well.
fn data(state: &State, call: &Call<'_>, props: Props) -> Answer {
    if call.path("build") != build() {
        return Err(Fail::new(404, "not_found"));
    }
    match props(state, call) {
        Ok(props) => Ok(json!({ "pageProps": props, "__N_SSP": true })),
        Err(Turn::To(path)) => Ok(json!({
            "pageProps": { "__N_REDIRECT": path, "__N_REDIRECT_STATUS": 307 },
            "__N_SSP": true,
        })),
        Err(Turn::Lost) => Err(Fail {
            status: 404,
            body: json!({ "notFound": true }),
        }),
    }
}

/// The whole document of a page.
fn page(
    state: &State,
    call: &mut Call<'_>,
    route: &str,
    props: Props,
    body: Body,
) -> Result<String, Fail> {
    match props(state, call) {
        Ok(props) => {
            let (title, main) = body(&props);
            Ok(document(call, route, &title, &props, &main))
        }
        Err(Turn::To(path)) => Err(Fail::redirect(call, &path)),
        Err(Turn::Lost) => Err(Fail::not_found(route)),
    }
}

// The data of the pages

/// What a card of a course shows.
fn card(course: &Course) -> Value {
    let topic = CONTENT.topics.iter().find(|one| one.slug == course.topic);
    let teacher = teacher(&course.teacher);
    json!({
        "slug": course.slug,
        "title": course.title,
        "line": course.line,
        "topic": course.topic,
        "topicName": topic.map(|topic| &topic.name),
        "level": course.level,
        "price": course.price,
        "opens": course.opens,
        "count": course.lessons.len(),
        "minutes": course.minutes(),
        "teacher": { "slug": course.teacher, "name": teacher.map(|teacher| &teacher.name) },
        "learners": course.learners,
        "rating": rating(course),
        "reviews": course.reviews,
    })
}

fn cards<'a>(courses: impl IntoIterator<Item = &'a Course>) -> Vec<Value> {
    courses.into_iter().map(card).collect()
}

fn topics() -> Vec<Value> {
    let count = |slug: &str| {
        let courses = CONTENT.courses.iter();
        courses.filter(|course| course.topic == slug).count()
    };
    CONTENT
        .topics
        .iter()
        .map(|topic| json!({ "slug": topic.slug, "name": topic.name, "count": count(&topic.slug) }))
        .collect()
}

fn home(state: &State, call: &Call<'_>) -> Result<Value, Turn> {
    let named = |slugs: &[&str]| cards(slugs.iter().filter_map(|slug| course(slug)));
    let taste = course("how-cities-grew").ok_or(Turn::Lost)?;
    let first = &taste.lessons[0];
    let teachers = CONTENT.teachers.iter().take(4).map(
        |teacher| json!({ "slug": teacher.slug, "name": teacher.name, "craft": teacher.craft }),
    );
    Ok(json!({
        "viewer": viewer(state, call),
        "featured": named(&["bookbinding-by-hand"])[0],
        "topics": topics(),
        "picks": named(&["reading-the-night-sky", "kitchen-chemistry", "how-to-listen-to-a-quartet"]),
        "taste": {
            "course": taste.slug, "courseTitle": taste.title,
            "lesson": first.slug, "title": first.title, "text": first.parts[1],
        },
        "teachers": teachers.collect::<Vec<_>>(),
    }))
}

/// One page of the courses that fit the filters of a call.
fn list(call: &Call<'_>) -> Value {
    const PAGE: usize = 6;
    let asked = |name: &str| call.param(name).filter(|value| !value.is_empty());
    let mut found: Vec<&Course> = CONTENT
        .courses
        .iter()
        .filter(|course| asked("topic").is_none_or(|topic| course.topic == topic))
        .filter(|course| asked("level").is_none_or(|level| course.level.to_lowercase() == level))
        .filter(|course| {
            asked("price").is_none_or(|price| (price == "free") == (course.price == 0))
        })
        .collect();
    match asked("sort") {
        Some("newest") => found.sort_by(|a, b| b.released.cmp(&a.released)),
        Some("shortest") => found.sort_by_key(|course| course.minutes()),
        _ => found.sort_by_key(|course| std::cmp::Reverse(course.learners)),
    }
    let pages = found.len().div_ceil(PAGE).max(1);
    let page = asked("page")
        .and_then(|page| page.parse::<usize>().ok())
        .unwrap_or(1)
        .clamp(1, pages);
    let rows = found.iter().copied().skip((page - 1) * PAGE).take(PAGE);
    json!({ "courses": cards(rows), "total": found.len(), "page": page, "pages": pages })
}

fn catalog(state: &State, call: &Call<'_>) -> Result<Value, Turn> {
    let asked = |name: &str| call.param(name).unwrap_or("");
    let topics = topics();
    Ok(json!({
        "viewer": viewer(state, call),
        "topics": topics,
        "filters": {
            "topic": asked("topic"), "level": asked("level"), "price": asked("price"),
            "sort": asked("sort"), "page": asked("page"),
        },
        "list": list(call),
    }))
}

/// How far a reader is in a course: the lessons that are done and the one to go on with.
fn progress(course: &Course, place: &Place) -> Value {
    let open = |lesson: &&Lesson| !done(lesson, Some(place));
    let next = course.lessons.iter().find(open);
    json!({
        "done": course.lessons.len() - course.lessons.iter().filter(open).count(),
        "next": next.unwrap_or(&course.lessons[0]).slug,
    })
}

fn done(lesson: &Lesson, place: Option<&Place>) -> bool {
    let read = place.and_then(|place| place.get(&lesson.slug));
    read.is_some_and(|read| *read >= lesson.parts.len())
}

/// The lessons of a course as its page and the side of a lesson list them.
fn lessons(course: &Course, place: Option<&Place>) -> Vec<Value> {
    let row = |lesson: &Lesson| {
        json!({
            "slug": lesson.slug, "title": lesson.title, "line": lesson.line,
            "minutes": lesson.minutes, "open": course.free(lesson), "done": done(lesson, place),
        })
    };
    course.lessons.iter().map(row).collect()
}

fn course_props(state: &State, call: &Call<'_>) -> Result<Value, Turn> {
    let course = course(call.path("slug")).ok_or(Turn::Lost)?;
    let place = state.place(&course.slug).filter(|_| signed_in(state, call));
    let mut shown = card(course);
    shown["about"] = json!(course.about);
    shown["learn"] = json!(course.learn);
    shown["lessons"] = json!(lessons(course, place));
    let (rows, next) = cut(&reviews_of(course), call, 4);
    Ok(json!({
        "viewer": viewer(state, call),
        "course": shown,
        "place": place.map(|place| progress(course, place)),
        "reviews": { "rows": rows, "next": next },
    }))
}

fn lesson_props(state: &State, call: &Call<'_>) -> Result<Value, Turn> {
    let course = course(call.path("slug")).ok_or(Turn::Lost)?;
    let lesson = course.lesson(call.path("lesson")).ok_or(Turn::Lost)?;
    let place = state.place(&course.slug).filter(|_| signed_in(state, call));
    if place.is_none() && !course.free(lesson) {
        let home = format!("/courses/{}", course.slug);
        return Err(Turn::To(match signed_in(state, call) {
            true => home,
            false => format!("/login?next={home}/lessons/{}", lesson.slug),
        }));
    }
    let parts = lesson.parts.iter().enumerate().map(|(n, text)| {
        let second = lesson.minutes * 60 * n / lesson.parts.len();
        json!({ "at": format!("{}:{:02}", second / 60, second % 60), "text": text })
    });
    Ok(json!({
        "viewer": viewer(state, call),
        "course": { "slug": course.slug, "title": course.title, "lessons": lessons(course, place) },
        "lesson": {
            "slug": lesson.slug, "title": lesson.title, "line": lesson.line,
            "minutes": lesson.minutes, "quiz": !lesson.quiz.is_empty(),
            "parts": parts.collect::<Vec<_>>(),
        },
        "enrolled": place.is_some(),
        "reached": place.and_then(|place| place.get(&lesson.slug)).unwrap_or(&0),
    }))
}

fn teacher_props(state: &State, call: &Call<'_>) -> Result<Value, Turn> {
    let teacher = teacher(call.path("slug")).ok_or(Turn::Lost)?;
    let taught = CONTENT
        .courses
        .iter()
        .filter(|course| course.teacher == teacher.slug);
    Ok(json!({
        "viewer": viewer(state, call),
        "teacher": { "slug": teacher.slug, "name": teacher.name, "craft": teacher.craft, "bio": teacher.bio },
        "courses": cards(taught),
    }))
}

/// A course that a reader can buy: it has a price and is open and not yet theirs.
fn for_sale(state: &State, slug: &str) -> bool {
    course(slug).is_some_and(|course| course.price > 0 && course.opens.is_none())
        && state.place(slug).is_none()
}

fn checkout(state: &State, call: &Call<'_>) -> Result<Value, Turn> {
    let course = course(call.path("slug")).ok_or(Turn::Lost)?;
    if !signed_in(state, call) {
        return Err(Turn::To(format!("/login?next=/checkout/{}", course.slug)));
    }
    if !for_sale(state, &course.slug) {
        return Err(Turn::To(format!("/courses/{}", course.slug)));
    }
    Ok(json!({
        "viewer": viewer(state, call),
        "course": card(course),
        "cards": [
            { "id": "card_4242", "name": "Card ending in 4242", "expires": "08/28" },
            { "id": "card_1881", "name": "Card ending in 1881", "expires": "03/27" },
        ],
    }))
}

fn learn(state: &State, call: &Call<'_>) -> Result<Value, Turn> {
    members_only(state, call)?;
    let rows = state.places.iter().filter_map(|(slug, place)| {
        let course = course(slug)?;
        let progress = progress(course, place);
        let next = course.lesson(progress["next"].as_str()?)?;
        let mut row = card(course);
        row["done"] = progress["done"].clone();
        row["next"] = json!({ "slug": next.slug, "title": next.title });
        Some(row)
    });
    Ok(json!({ "viewer": viewer(state, call), "courses": rows.collect::<Vec<_>>() }))
}

fn account(state: &State, call: &Call<'_>) -> Result<Value, Turn> {
    members_only(state, call)?;
    Ok(json!({
        "viewer": viewer(state, call),
        "profile": {
            "name": state.name, "about": state.about, "goal": state.goal,
            "reminders": state.reminders,
        },
    }))
}

fn closing(state: &State, call: &Call<'_>) -> Result<Value, Turn> {
    members_only(state, call)?;
    Ok(json!({ "viewer": viewer(state, call) }))
}

fn gate(state: &State, call: &Call<'_>) -> Result<Value, Turn> {
    match signed_in(state, call) {
        true => Err(Turn::To("/learn".to_owned())),
        false => Ok(json!({ "viewer": null })),
    }
}

// The calls of the pages

/// The reviews of a course from the newest to the oldest. They spread over the months
/// since it came out.
fn reviews_of(course: &Course) -> Vec<Value> {
    let number = |range: std::ops::Range<usize>| course.released[range].parse().unwrap_or(1);
    let (year, month): (usize, usize) = (number(0..4), number(5..7));
    let months = NOW.saturating_sub(year * 12 + month - 1);
    // Each course goes through the shared list from another place and in another step.
    let place = CONTENT
        .courses
        .iter()
        .position(|one| one.slug == course.slug)
        .unwrap_or(0);
    let step = [5, 7, 11, 13][place % 4];
    let shared = |n: usize| &CONTENT.reviews[(place * 5 + n * step) % CONTENT.reviews.len()];
    (0..course.reviews)
        .map(|n| {
            let review = course.own.get(n).unwrap_or_else(|| shared(n));
            let at = NOW - months * n / course.reviews;
            json!({
                "id": course.reviews - n, "name": review.name, "stars": review.stars,
                "text": review.text, "at": format!("{} {}", MONTHS[at % 12], at / 12),
            })
        })
        .collect()
}

/// The mean of the stars of a course with one digit behind the point.
fn rating(course: &Course) -> f64 {
    let rows = reviews_of(course);
    let stars: u64 = rows.iter().map(|row| number(&row["stars"])).sum();
    (stars as f64 * 10.0 / rows.len().max(1) as f64).round() / 10.0
}

fn found(slug: &str) -> Result<&'static Course, Fail> {
    course(slug).ok_or_else(|| refuse(404, "unknown_course", "There is no such course."))
}

fn reviews(_: &mut State, call: &mut Call<'_>) -> Answer {
    let mut rows = reviews_of(found(call.path("slug"))?);
    match call.param("sort") {
        Some("best") => rows.sort_by_key(|row| std::cmp::Reverse(row["stars"].as_u64())),
        Some("worst") => rows.sort_by_key(|row| row["stars"].as_u64()),
        _ => {}
    }
    let total = rows.len();
    let (rows, next) = cut(&rows, call, 4);
    Ok(json!({ "rows": rows, "next": next, "total": total }))
}

fn related(_: &mut State, call: &mut Call<'_>) -> Answer {
    let course = found(call.path("slug"))?;
    let mut others: Vec<&Course> = CONTENT
        .courses
        .iter()
        .filter(|other| other.slug != course.slug && other.opens.is_none())
        .collect();
    others.sort_by_key(|other| {
        (
            other.topic != course.topic,
            std::cmp::Reverse(other.learners),
        )
    });
    others.truncate(3);
    Ok(json!({ "courses": cards(others) }))
}

fn quiz(state: &mut State, call: &mut Call<'_>) -> Answer {
    let course = found(call.path("slug"))?;
    let lesson = course
        .lesson(call.path("lesson"))
        .filter(|lesson| !lesson.quiz.is_empty())
        .ok_or_else(|| refuse(404, "no_quiz", "This lesson has no quiz."))?;
    let mine = signed_in(state, call) && state.place(&course.slug).is_some();
    if !mine && !course.free(lesson) {
        return Err(refuse(
            403,
            "lesson_locked",
            "Enroll in the course to open this lesson.",
        ));
    }
    Ok(json!({ "lesson": lesson.slug, "questions": lesson.quiz }))
}

fn search(_: &mut State, call: &mut Call<'_>) -> Answer {
    let wanted = call.param("q").unwrap_or("").to_lowercase();
    let fits = |texts: [&str; 2]| {
        texts
            .iter()
            .any(|text| text.to_lowercase().contains(&wanted))
    };
    let courses = CONTENT
        .courses
        .iter()
        .filter(|course| fits([&course.title, &course.line]));
    let lessons = CONTENT.courses.iter().flat_map(|course| {
        let lessons = course.lessons.iter();
        lessons
            .filter(|lesson| fits([&lesson.title, &lesson.line]))
            .map(|lesson| {
                json!({
                    "course": course.slug, "courseTitle": course.title, "slug": lesson.slug,
                    "title": lesson.title, "open": course.free(lesson),
                })
            })
    });
    let teachers = CONTENT
        .teachers
        .iter()
        .filter(|teacher| fits([&teacher.name, &teacher.craft]))
        .map(
            |teacher| json!({ "slug": teacher.slug, "name": teacher.name, "craft": teacher.craft }),
        );
    Ok(json!({
        "courses": cards(courses.take(4)),
        "lessons": lessons.take(5).collect::<Vec<_>>(),
        "teachers": teachers.take(3).collect::<Vec<_>>(),
    }))
}

fn log_out(_: &mut State, call: &mut Call<'_>) -> Answer {
    end_session(call);
    Ok(Value::Null)
}

fn end_session(call: &mut Call<'_>) {
    let gone = format!("{COOKIE}=; Path=/; Max-Age=0; SameSite=Lax; HttpOnly");
    call.set_header("set-cookie", &gone);
}

// The actions

/// The answer to an action. Row 0 names the row that holds the result.
fn rows(result: Value) -> Answer {
    let head = json!({ "a": "$@1", "f": "", "b": build() });
    Ok(json!(format!("0:{head}\n1:{result}\n")))
}

fn no(message: &str) -> Answer {
    rows(json!({ "ok": false, "message": message }))
}

/// An id of another build or of another page is no action of this one.
fn known(call: &Call<'_>, id: &str) -> Result<(), Fail> {
    match call.request.header("next-action") == Some(id) {
        true => Ok(()),
        false => Err(refuse(404, "unknown_action", "Failed to find this action.")),
    }
}

fn is_address(text: &str) -> bool {
    text.split_once('@')
        .is_some_and(|(name, host)| !name.is_empty() && host.contains('.'))
}

fn subscribe(state: &mut State, call: &mut Call<'_>) -> Answer {
    known(call, SUBSCRIBE)?;
    let email = call.text("1_email").trim().to_lowercase();
    if !is_address(&email) {
        return no("This does not look like an email address.");
    }
    if state.subscribers.contains(&email) {
        return rows(json!({ "ok": true, "message": "You are already on the list." }));
    }
    state.subscribers.push(email);
    rows(
        json!({ "ok": true, "message": "Thank you. The next letter goes out on the first Sunday of the month." }),
    )
}

fn enroll(state: &mut State, call: &mut Call<'_>) -> Answer {
    known(call, ENROLL)?;
    let course = found(call.path("slug"))?;
    if course.opens.is_some() {
        return no("This course is not open yet.");
    }
    if course.price > 0 && state.place(&course.slug).is_none() {
        return no("This course has a price. Buy it first.");
    }
    if state.place(&course.slug).is_none() {
        state.places.push((course.slug.clone(), Place::new()));
    }
    let place = state
        .place(&course.slug)
        .map(|place| progress(course, place));
    rows(json!({ "ok": true, "place": place }))
}

/// Keeps the number of parts read. The body is the list of arguments: `[3]`.
fn save_progress(state: &mut State, call: &mut Call<'_>) -> Answer {
    known(call, PROGRESS)?;
    let course = found(call.path("slug"))?;
    let lesson = course
        .lesson(call.path("lesson"))
        .ok_or_else(|| refuse(404, "unknown_lesson", "There is no such lesson."))?;
    let arguments: Value = serde_json::from_slice(&call.request.body).unwrap_or_default();
    let Some(read) = arguments[0].as_u64() else {
        return no("Say how many parts were read.");
    };
    let mine = state
        .places
        .iter_mut()
        .find(|(slug, _)| *slug == course.slug);
    let Some((_, place)) = mine else {
        return no("Enroll to keep your place.");
    };
    let read = usize::try_from(read)
        .unwrap_or(usize::MAX)
        .min(lesson.parts.len());
    let reached = place.entry(lesson.slug.clone()).or_default();
    *reached = read.max(*reached);
    rows(json!({ "ok": true, "reached": reached, "total": lesson.parts.len() }))
}

fn write_to_teacher(state: &mut State, call: &mut Call<'_>) -> Answer {
    known(call, MESSAGE)?;
    let teacher = teacher(call.path("slug"))
        .ok_or_else(|| refuse(404, "unknown_teacher", "There is no such teacher."))?;
    if !is_address(call.text("1_email")) {
        return no("This does not look like an email address.");
    }
    if call.text("1_message").trim().is_empty() || call.text("1_name").trim().is_empty() {
        return no("Write a few words and your name.");
    }
    state.messages += 1;
    let first = teacher.name.split(' ').next().unwrap_or_default();
    rows(json!({
        "ok": true, "number": 4_100 + state.messages,
        "message": format!("Your message is on its way. {first} usually answers within two days."),
    }))
}

fn log_in(state: &mut State, call: &mut Call<'_>) -> Answer {
    known(call, LOG_IN)?;
    if (call.text("1_email").trim(), call.text("1_password")) != (DEMO.0, DEMO.1) {
        return no("Email or password is wrong.");
    }
    if state.closed {
        return no("This account is closed.");
    }
    call.set_cookie(COOKIE, SESSION, true);
    // Only a path of this site. A browser reads a backslash as a slash and a line break
    // would start another header.
    let local = |path: &&str| {
        path.starts_with('/')
            && !path.starts_with("//")
            && !path.contains(|letter: char| letter == '\\' || letter.is_control())
    };
    let target = call
        .param("next")
        .filter(local)
        .unwrap_or("/learn")
        .to_owned();
    call.set_header("x-action-redirect", &target);
    rows(json!({ "ok": true, "viewer": { "name": state.name, "email": DEMO.0 } }))
}

/// What a gift code is worth in dollars.
fn worth(code: &str) -> Option<u32> {
    [("WINTER-30", 30), ("FOR-A-FRIEND", 45)]
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(code))
        .map(|(_, amount)| *amount)
}

fn buy(state: &mut State, call: &mut Call<'_>) -> Answer {
    known(call, BUY)?;
    let course = found(call.path("slug"))?;
    if !for_sale(state, &course.slug) {
        return no("You cannot buy this course.");
    }
    if !["card_4242", "card_1881"].contains(&call.text("1_card")) {
        return no("Choose one of your cards.");
    }
    let gift = match call.text("1_gift") {
        "" => 0,
        code => match worth(code) {
            Some(amount) => amount,
            None => return no("This gift code is not known."),
        },
    };
    state.places.push((course.slug.clone(), Place::new()));
    call.set_header("x-action-redirect", &format!("/courses/{}", course.slug));
    rows(json!({
        "ok": true, "paid": course.price.saturating_sub(gift),
        "message": "The course is yours. We sent you a receipt.",
    }))
}

fn update_profile(state: &mut State, call: &mut Call<'_>) -> Answer {
    known(call, PROFILE)?;
    let name = call.text("1_name").trim();
    if name.is_empty() || name.chars().count() > 60 {
        return no("Enter a name with up to 60 letters.");
    }
    if !["30", "60", "120", "240"].contains(&call.text("1_goal")) {
        return no("Choose one of the times.");
    }
    state.name = name.to_owned();
    state.about = call.text("1_about").trim().chars().take(300).collect();
    state.goal = call.text("1_goal").to_owned();
    state.reminders = call.text("1_reminders") == "on";
    rows(json!({ "ok": true, "name": state.name, "message": "Your changes are saved." }))
}

fn close_account(state: &mut State, call: &mut Call<'_>) -> Answer {
    known(call, CLOSE)?;
    if call.text("1_email").trim() != DEMO.0 {
        return no("This is not the email of your account.");
    }
    state.closed = true;
    end_session(call);
    call.set_header("x-action-redirect", "/");
    rows(json!({ "ok": true, "message": "Your account is closed." }))
}

// What no page asks for

fn certificate(state: &mut State, call: &mut Call<'_>) -> Answer {
    let course = found(call.path("slug"))?;
    let place = state.place(&course.slug);
    if !course.lessons.iter().all(|lesson| done(lesson, place)) {
        return Err(refuse(
            409,
            "not_finished",
            "The certificate comes with the last lesson.",
        ));
    }
    let safe = |text: &str| text.replace(['(', ')', '\\'], "");
    let drawn = format!(
        "BT /F1 30 Tf 90 420 Td ({}) Tj 0 -44 Td /F1 16 Tf (has finished {}) Tj ET",
        safe(&state.name),
        safe(&course.title)
    );
    Ok(json!(pdf(&drawn)))
}

/// One page of a PDF with the drawing given.
fn pdf(drawn: &str) -> String {
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 842 595] /Contents 5 0 R /Resources << /Font << /F1 4 0 R >> >> >>".to_owned(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Times-Roman >>".to_owned(),
        format!("<< /Length {} >>\nstream\n{drawn}\nendstream", drawn.len()),
    ];
    let mut text = "%PDF-1.4\n".to_owned();
    let mut table = String::new();
    for (n, object) in objects.iter().enumerate() {
        table.push_str(&format!("{:010} 00000 n \n", text.len()));
        text.push_str(&format!("{} 0 obj\n{object}\nendobj\n", n + 1));
    }
    let start = text.len();
    format!(
        "{text}xref\n0 6\n0000000000 65535 f \n{table}trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n"
    )
}

fn gift(_: &mut State, call: &mut Call<'_>) -> Answer {
    let code = call.path("code");
    let amount =
        worth(code).ok_or_else(|| refuse(404, "unknown_code", "This gift code is not known."))?;
    Ok(json!({ "code": code.to_uppercase(), "amount": amount }))
}

fn studio(_: &mut State, _: &mut Call<'_>) -> Answer {
    Err(refuse(
        403,
        "teachers_only",
        "The studio is for people who teach here.",
    ))
}

// The documents

/// The build id: the folder of the manifest.
fn build() -> &'static str {
    manifest_file().0
}

/// The build id and the text of the manifest that maps routes to scripts.
fn manifest_file() -> (&'static str, &'static str) {
    Academy::FILES
        .iter()
        .find_map(|file| {
            let id = file
                .path
                .strip_prefix("/_next/static/")?
                .strip_suffix("/_buildManifest.js")?;
            Some((id, file.body))
        })
        .expect("the build has a manifest")
}

static MANIFEST: LazyLock<Value> = LazyLock::new(|| {
    let (_, text) = manifest_file();
    let json = text
        .split_once('=')
        .and_then(|(_, rest)| rest.split_once(",self."));
    json.and_then(|(json, _)| serde_json::from_str(json).ok())
        .expect("the manifest is readable")
});

fn document(call: &Call<'_>, route: &str, title: &str, props: &Value, main: &str) -> String {
    let mut query: serde_json::Map<String, Value> = call
        .path
        .iter()
        .map(|(name, value)| ((*name).to_owned(), json!(value)))
        .collect();
    let asked = call.request.query.iter();
    query.extend(asked.map(|(name, value)| (name.clone(), json!(value))));
    let mut data = json!({
        "props": { "pageProps": props },
        "page": route,
        "query": query,
        "buildId": build(),
        "runtimeConfig": { "certificates": false, "gifts": false },
        "isFallback": false,
        "scriptLoader": [],
    });
    // These two pages have no data route: only the frame around them knows the reader.
    if ["/login", "/account/close"].contains(&route) {
        data["appGip"] = json!(true);
    } else {
        data["props"]["__N_SSP"] = json!(true);
        data["gssp"] = json!(true);
    }
    // A closing tag inside the data must not end the script.
    let data = data.to_string().replace('<', "\\u003c");
    let script = |file: &str| format!("<script src=\"/_next/{file}\" defer=\"\"></script>");
    let scripts: String = ["/_app", route]
        .iter()
        .flat_map(|route| MANIFEST[*route].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .map(script)
        .chain(
            ["_buildManifest.js", "_ssgManifest.js"]
                .map(|file| script(&format!("static/{}/{file}", build()))),
        )
        .collect();
    let style = Academy::FILES
        .iter()
        .find(|file| file.path.ends_with(".css"))
        .map_or("", |file| file.path);
    let title = escape(title);
    let header = header_html(route, &props["viewer"]);
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charSet=\"utf-8\"/><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"/><title>{title} at Academy</title><meta name=\"description\" content=\"Short courses in craft and nature and history and music.\"/><link rel=\"icon\" href=\"/favicon.svg\"/><link rel=\"stylesheet\" href=\"{style}\" data-n-g=\"\"/>{scripts}</head><body><div id=\"__next\">{header}{main}{FOOTER}</div><script id=\"__NEXT_DATA__\" type=\"application/json\">{data}</script></body></html>"
    )
}

const FOOTER: &str = "<footer class=\"foot\"><p class=\"brand\">Academy</p><p>Short courses in craft and nature and history. Made slowly and kept for good.</p><p>You can return a course within 14 days.</p></footer><p class=\"unseen\" aria-live=\"polite\"></p>";

const GLASS: (&str, u32) = ("M9 3.5a5.5 5.5 0 1 0 0 11a5.5 5.5 0 0 0 0-11M13 13l4 4", 18);
const LOCK: (&str, u32) = ("M5 9h10v8H5zM7 9V6.5a3 3 0 0 1 6 0V9", 16);
const TICK: (&str, u32) = ("M4 10.5l4 4L16 6", 16);
const DOWN: (&str, u32) = ("M5 8l5 5l5-5", 14);

fn icon((path, size): (&str, u32)) -> String {
    format!(
        "<svg viewBox=\"0 0 20 20\" width=\"{size}\" height=\"{size}\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"{path}\"></path></svg>"
    )
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A value of the data as the page writes it: escaped text or a number.
fn text(value: &Value) -> String {
    match value {
        Value::String(text) => escape(text),
        Value::Number(number) => match number.as_u64() {
            Some(whole) => thousands(whole),
            None => number.to_string(),
        },
        _ => String::new(),
    }
}

fn thousands(number: u64) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (n, digit) in digits.chars().enumerate() {
        if n > 0 && (digits.len() - n).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// A number with its word: `1 course` or `3 courses`.
fn many(count: u64, word: &str) -> String {
    let more = if count == 1 { "" } else { "s" };
    format!("{} {word}{more}", thousands(count))
}

fn length(minutes: u64) -> String {
    match minutes {
        0..60 => format!("{minutes} min"),
        _ => format!("{} h {} min", minutes / 60, minutes % 60),
    }
}

fn price(course: &Value) -> String {
    match (course["opens"].as_str(), course["price"].as_u64()) {
        (Some(day), _) => format!("Opens {day}"),
        (None, Some(price)) if price > 0 => format!("${}", thousands(price)),
        _ => "Free".to_owned(),
    }
}

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

/// Every item of a list written by `each` with its place in the list.
fn each(list: &Value, each: impl Fn(usize, &Value) -> String) -> String {
    let items = list.as_array().into_iter().flatten().enumerate();
    items.map(|(n, item)| each(n, item)).collect()
}

fn paragraphs(list: &Value) -> String {
    each(list, |_, line| format!("<p>{}</p>", text(line)))
}

fn first_name(name: &Value) -> String {
    let name = name.as_str().unwrap_or("");
    escape(name.split(' ').next().unwrap_or(""))
}

fn face(teacher: &Value, large: &str) -> String {
    let name = teacher["name"].as_str().unwrap_or("");
    let letters: String = name
        .split(' ')
        .filter_map(|word| word.chars().next())
        .collect();
    let slug = text(&teacher["slug"]);
    format!("<span class=\"face {slug}{large}\" aria-hidden=\"true\">{letters}</span>")
}

fn cover(course: &Value) -> String {
    let slug = text(&course["slug"]);
    format!("<img src=\"/covers/{slug}.svg\" alt=\"\" width=\"480\" height=\"360\"/>")
}

fn cards_html(courses: &Value) -> String {
    let all = each(courses, |_, course| {
        format!(
            "<article class=\"card\"><a href=\"/courses/{}\">{}<h3>{}</h3><p>{}</p></a><p class=\"facts\"><span>{}</span><span class=\"cost\">{}</span></p></article>",
            text(&course["slug"]),
            cover(course),
            text(&course["title"]),
            text(&course["line"]),
            text(&course["teacher"]["name"]),
            price(course),
        )
    });
    format!("<div class=\"cards\">{all}</div>")
}

fn header_html(route: &str, viewer: &Value) -> String {
    let link = |href: &str, name: &str| {
        let here = if href == route {
            " aria-current=\"page\""
        } else {
            ""
        };
        format!("<a href=\"{href}\"{here}>{name}</a>")
    };
    let (mine, account) = match viewer["name"].as_str() {
        Some(name) => (
            link("/learn", "My courses"),
            format!(
                "<div class=\"account\"><button type=\"button\" aria-expanded=\"false\" aria-haspopup=\"true\">{} {}</button></div>",
                escape(name),
                icon(DOWN)
            ),
        ),
        None => (
            String::new(),
            "<a class=\"enter\" href=\"/login\">Log in</a>".to_owned(),
        ),
    };
    format!(
        "<header class=\"top\"><a class=\"brand\" href=\"/\">Academy</a><nav aria-label=\"Main\">{}{mine}</nav><button type=\"button\" class=\"find\">{} Search</button>{account}</header>",
        link("/courses", "Courses"),
        icon(GLASS)
    )
}

const MAIN: &str = "<main id=\"main\" tabindex=\"-1\"";

fn home_html(props: &Value) -> (String, String) {
    let (featured, taste) = (&props["featured"], &props["taste"]);
    let lesson = format!(
        "/courses/{}/lessons/{}",
        text(&taste["course"]),
        text(&taste["lesson"])
    );
    let subjects = each(&props["topics"], |_, topic| {
        format!(
            "<li><a href=\"/courses?topic={}\"><b>{}</b><span>{}</span></a></li>",
            text(&topic["slug"]),
            text(&topic["name"]),
            many(number(&topic["count"]), "course")
        )
    });
    let people = each(&props["teachers"], |_, teacher| {
        format!(
            "<li><a href=\"/teachers/{}\">{}<b>{}</b><span>{}</span></a></li>",
            text(&teacher["slug"]),
            face(teacher, ""),
            text(&teacher["name"]),
            text(&teacher["craft"])
        )
    });
    let html = format!(
        "{MAIN} class=\"home\">\
        <section class=\"hero\"><div><h1>Learn one thing well this winter</h1><p class=\"lead\">Short courses from people who do it for a living. Read a lesson over breakfast and practise it all day.</p><p class=\"ways\"><a class=\"button\" href=\"/courses\">See all courses</a><a class=\"quiet\" href=\"{lesson}\">Read a free lesson</a></p></div><a class=\"plate\" href=\"/courses/{}\">{}<span><b>{}</b> with {}</span></a></section>\
        <section><h2>Choose a subject</h2><ul class=\"subjects\">{subjects}</ul></section>\
        <section><h2>Good places to start</h2>{}</section>\
        <section class=\"taste\"><blockquote>{}</blockquote><p>From <a href=\"{lesson}\">{}</a> in {}</p></section>\
        <section><h2>People who teach here</h2><ul class=\"people\">{people}</ul></section>\
        <section class=\"letter\"><div><h2>One letter a month</h2><p>New courses and one small thing to try at home.</p></div><form><label>Email<input type=\"email\" name=\"email\" required autocomplete=\"email\"/></label><button class=\"button\">Subscribe</button></form></section></main>",
        text(&featured["slug"]),
        cover(featured),
        text(&featured["title"]),
        text(&featured["teacher"]["name"]),
        cards_html(&props["picks"]),
        text(&taste["text"]),
        text(&taste["title"]),
        text(&taste["courseTitle"]),
    );
    ("Short courses".to_owned(), html)
}

/// A select box with the value of a filter chosen.
fn choice(label: &str, value: &Value, options: &[(&str, &str)]) -> String {
    let options: String = options
        .iter()
        .map(|(key, name)| {
            let picked = if value == key { " selected" } else { "" };
            format!("<option value=\"{key}\"{picked}>{name}</option>")
        })
        .collect();
    format!("<label>{label}<select>{options}</select></label>")
}

fn catalog_html(props: &Value) -> (String, String) {
    let (filters, list) = (&props["filters"], &props["list"]);
    let chip = |slug: &str, name: &str| {
        let pressed = filters["topic"] == slug;
        format!("<button type=\"button\" aria-pressed=\"{pressed}\">{name}</button>")
    };
    let chips = each(&props["topics"], |_, topic| {
        chip(&text(&topic["slug"]), &text(&topic["name"]))
    });
    let level = [
        ("", "Any level"),
        ("beginner", "Beginner"),
        ("intermediate", "Intermediate"),
        ("advanced", "Advanced"),
    ];
    let cost = [("", "Any price"), ("free", "Free"), ("paid", "Paid")];
    let sort = [
        ("", "Most readers"),
        ("newest", "Newest"),
        ("shortest", "Shortest"),
    ];
    let (page, pages) = (number(&list["page"]), number(&list["pages"]));
    let courses = match number(&list["total"]) {
        0 => "<div class=\"empty\"><h2>No course fits all of this</h2><p>Try another level or <button type=\"button\" class=\"link\">clear the filters</button>.</p></div>".to_owned(),
        _ => cards_html(&list["courses"]),
    };
    let off = |off: bool| if off { " disabled" } else { "" };
    let numbers: String = (1..=pages)
        .map(|n| {
            let here = if n == page {
                " aria-current=\"page\""
            } else {
                ""
            };
            format!("<button type=\"button\" aria-label=\"Page {n}\"{here}>{n}</button>")
        })
        .collect();
    let pager = match pages {
        0 | 1 => String::new(),
        _ => format!(
            "<nav class=\"pager\" aria-label=\"Pages\"><button type=\"button\"{}>Previous</button>{numbers}<button type=\"button\"{}>Next</button></nav>",
            off(page == 1),
            off(page == pages)
        ),
    };
    let html = format!(
        "{MAIN} class=\"page\"><h1>All courses</h1><p class=\"lead\">A course is yours to keep. Take it as slowly as you like.</p>\
        <div class=\"filters\"><div class=\"chips\" role=\"group\" aria-label=\"Subject\">{}{chips}</div>{}{}{}</div>\
        <p class=\"count\" role=\"status\">{}</p><div aria-busy=\"false\">{courses}</div>{pager}</main>",
        chip("", "All"),
        choice("Level", &filters["level"], &level),
        choice("Price", &filters["price"], &cost),
        choice("Sort by", &filters["sort"], &sort),
        many(number(&list["total"]), "course"),
    );
    ("All courses".to_owned(), html)
}

/// What stands under the price of a course: the way to it or the place in it.
fn offer_html(props: &Value) -> String {
    let (course, place) = (&props["course"], &props["place"]);
    let (slug, paid) = (text(&course["slug"]), number(&course["price"]) > 0);
    let wide =
        |href: &str, name: &str| format!("<a class=\"button wide\" href=\"{href}\">{name}</a>");
    if let Some(day) = course["opens"].as_str() {
        return format!(
            "<p class=\"soon\">The first lesson opens on {day}. The monthly letter tells you when it is there.</p>"
        );
    }
    if place.is_object() {
        let (done, all) = (number(&place["done"]), number(&course["count"]));
        let name = match done {
            0 => "Start the first lesson",
            done if done == all => "Read it again",
            _ => "Continue",
        };
        let next = format!("/courses/{slug}/lessons/{}", text(&place["next"]));
        return format!(
            "<progress value=\"{done}\" max=\"{all}\" aria-label=\"Lessons done\"></progress><p>{done} of {all} lessons done</p>{}",
            wide(&next, name)
        );
    }
    match (props["viewer"].is_null(), paid) {
        (true, true) => wide(&format!("/login?next=/courses/{slug}"), "Log in to buy"),
        (true, false) => wide(&format!("/login?next=/courses/{slug}"), "Log in to enroll"),
        (false, true) => wide(&format!("/checkout/{slug}"), "Buy this course"),
        (false, false) => {
            "<button type=\"button\" class=\"button wide\">Enroll for free</button>".to_owned()
        }
    }
}

fn reviews_html(course: &Value, reviews: &Value) -> String {
    if number(&course["reviews"]) == 0 {
        return String::new();
    }
    let rows = each(&reviews["rows"], |_, review| {
        format!(
            "<li><p class=\"stars\">{} out of 5</p><p>{}</p><p class=\"who\"><b>{}</b> <span>{}</span></p></li>",
            text(&review["stars"]),
            text(&review["text"]),
            text(&review["name"]),
            text(&review["at"])
        )
    });
    let more = match reviews["next"].is_string() {
        true => "<button type=\"button\" class=\"button light\">Show more reviews</button>",
        false => "",
    };
    format!(
        "<section class=\"reviews\"><div class=\"bar\"><h2>{}</h2>{}</div><ul aria-busy=\"false\">{rows}</ul>{more}</section>",
        many(number(&course["reviews"]), "review"),
        choice(
            "Sort by",
            &json!(""),
            &[
                ("", "Newest"),
                ("best", "Best first"),
                ("worst", "Worst first")
            ]
        )
    )
}

fn course_html(props: &Value) -> (String, String) {
    let course = &props["course"];
    let (slug, teacher) = (text(&course["slug"]), &course["teacher"]);
    let mine = props["place"].is_object();
    let is = |value: &Value| value.as_bool() == Some(true);
    let tick = icon(TICK);
    let learn = each(&course["learn"], |_, line| {
        format!("<li>{tick}<span>{}</span></li>", text(line))
    });
    let syllabus = each(&course["lessons"], |n, lesson| {
        let title = text(&lesson["title"]);
        let title = match is(&lesson["open"]) || mine {
            true => format!(
                "<a href=\"/courses/{slug}/lessons/{}\">{title}</a>",
                text(&lesson["slug"])
            ),
            false => title,
        };
        let state = match (is(&lesson["done"]), mine, is(&lesson["open"])) {
            (true, ..) => format!("{tick} Done"),
            (false, true, _) => String::new(),
            (false, false, true) => "Free to read".to_owned(),
            _ => format!("{}<span class=\"unseen\">Locked</span>", icon(LOCK)),
        };
        format!(
            "<li><span class=\"number\">{}</span><div><h3>{title}</h3><p>{}</p></div><span class=\"state\">{state}</span><span class=\"minutes\">{} min</span></li>",
            n + 1,
            text(&lesson["line"]),
            text(&lesson["minutes"])
        )
    });
    let fact = |name: &str, value: String| format!("<div><dt>{name}</dt><dd>{value}</dd></div>");
    let mut facts = fact(
        "Length",
        format!(
            "{} in {}",
            many(number(&course["count"]), "lesson"),
            length(number(&course["minutes"]))
        ),
    );
    facts += &fact("Level", text(&course["level"]));
    if number(&course["learners"]) > 0 {
        facts += &fact("Readers", text(&course["learners"]));
        facts += &fact("Rating", format!("{} out of 5", text(&course["rating"])));
    }
    let ghosts = "<div class=\"card ghost\"><i></i><b></b><b></b></div>".repeat(3);
    let html = format!(
        "{MAIN} class=\"page\"><div class=\"split\"><div>\
        <p class=\"kicker\"><a href=\"/courses?topic={}\">{}</a></p><h1>{}</h1><p class=\"lead\">{}</p>\
        <p class=\"by\">{}<span>Taught by <a href=\"/teachers/{}\">{}</a></span></p>\
        <section class=\"prose\">{}</section>\
        <section><h2>What you will learn</h2><ul class=\"ticks\">{learn}</ul></section>\
        <section><h2>Lessons</h2><ol class=\"syllabus\">{syllabus}</ol></section>{}</div>\
        <aside class=\"offer\">{}<div><p class=\"price\">{}</p>{}<dl>{facts}</dl></div></aside></div>\
        <section><h2>Readers also took</h2><div class=\"cards\" aria-hidden=\"true\">{ghosts}</div></section></main>",
        text(&course["topic"]),
        text(&course["topicName"]),
        text(&course["title"]),
        text(&course["line"]),
        face(teacher, ""),
        text(&teacher["slug"]),
        text(&teacher["name"]),
        paragraphs(&course["about"]),
        reviews_html(course, &props["reviews"]),
        cover(course),
        if mine {
            "Yours to keep".to_owned()
        } else {
            price(course)
        },
        offer_html(props),
    );
    (course["title"].as_str().unwrap_or("").to_owned(), html)
}

fn lesson_html(props: &Value) -> (String, String) {
    let (course, lesson) = (&props["course"], &props["lesson"]);
    let (slug, here) = (text(&course["slug"]), &lesson["slug"]);
    let enrolled = props["enrolled"] == true;
    let (reached, total) = (
        number(&props["reached"]) as usize,
        lesson["parts"].as_array().map_or(0, Vec::len),
    );
    let all = course["lessons"].as_array().map_or(&[][..], Vec::as_slice);
    let at = all.iter().position(|one| one["slug"] == *here).unwrap_or(0);
    let readable = |one: &&Value| one["open"] == true || enrolled;
    let href = |one: &Value| format!("/courses/{slug}/lessons/{}", text(&one["slug"]));
    let rail = each(&course["lessons"], |n, one| {
        let title = text(&one["title"]);
        let name = match (n == at, readable(&one)) {
            (true, _) => format!("<b>{title}</b>"),
            (false, true) => format!("<a href=\"{}\">{title}</a>", href(one)),
            _ => format!("<span>{title}</span>"),
        };
        let done = match n == at {
            true => reached == total,
            false => one["done"] == true,
        };
        let mark = match (done, readable(&one)) {
            (true, _) => icon(TICK),
            (false, true) => String::new(),
            _ => icon(LOCK),
        };
        let class = if n == at { "here" } else { "" };
        format!("<li class=\"{class}\">{name}{mark}</li>")
    });
    let parts = each(&lesson["parts"], |n, part| {
        let class = match n.cmp(&reached) {
            std::cmp::Ordering::Less => "read",
            std::cmp::Ordering::Equal => "now",
            std::cmp::Ordering::Greater => "ahead",
        };
        format!(
            "<p class=\"{class}\"><time>{}</time><span>{}</span></p>",
            text(&part["at"]),
            text(&part["text"])
        )
    });
    let onward = match reached + 1 {
        now if now < total => "<button type=\"button\" class=\"button\">Go on</button>".to_owned(),
        now if now == total => {
            "<button type=\"button\" class=\"button\">Finish the lesson</button>".to_owned()
        }
        _ => format!(
            "<p role=\"status\">{} You finished this lesson.</p>",
            icon(TICK)
        ),
    };
    let keep = match (enrolled, props["viewer"].is_null()) {
        (true, _) => String::new(),
        (false, false) => {
            format!("<a href=\"/courses/{slug}\">Enroll to keep your place</a>")
        }
        (false, true) => format!(
            "<a href=\"/login?next={}\">Log in to keep your place</a>",
            href(lesson)
        ),
    };
    let quiz = match lesson["quiz"] == true {
        true => {
            "<section class=\"quiz\"><h2>Check yourself</h2><p>A question or two about this lesson. Nobody sees your answers.</p><button type=\"button\" class=\"button light\">Take the quiz</button></section>"
        }
        false => "",
    };
    let turn = |one: &Value, label: &str| {
        format!(
            "<a href=\"{}\"><small>{label}</small>{}</a>",
            href(one),
            text(&one["title"])
        )
    };
    let before = at.checked_sub(1).and_then(|n| all.get(n)).filter(readable);
    let next = all.get(at + 1).filter(readable);
    let title = text(&course["title"]);
    let html = format!(
        "{MAIN} class=\"page reader\"><aside class=\"rail\"><p><a href=\"/courses/{slug}\">{title}</a></p><ol>{rail}</ol></aside>\
        <article><p class=\"kicker\">Lesson {} of {}</p><h1>{}</h1><p class=\"lead\">{}</p>\
        <progress value=\"{reached}\" max=\"{total}\" aria-label=\"Read so far\"></progress>\
        <div class=\"transcript\">{parts}</div>\
        <div class=\"onward\">{onward}<small role=\"status\">{keep}</small></div>{quiz}\
        <nav class=\"turn\" aria-label=\"Lessons before and after\">{}{}</nav></article></main>",
        at + 1,
        all.len(),
        text(&lesson["title"]),
        text(&lesson["line"]),
        before.map_or("<span></span>".to_owned(), |one| turn(one, "Before this")),
        next.map_or_else(
            || format!("<a href=\"/courses/{slug}\"><small>Back to</small>{title}</a>"),
            |one| turn(one, "Next lesson")
        ),
    );
    (lesson["title"].as_str().unwrap_or("").to_owned(), html)
}

fn teacher_html(props: &Value) -> (String, String) {
    let teacher = &props["teacher"];
    let first = first_name(&teacher["name"]);
    let html = format!(
        "{MAIN} class=\"page\"><div class=\"person\">{}<div><p class=\"kicker\">{}</p><h1>{}</h1><div class=\"prose\">{}</div><button type=\"button\" class=\"button light\">Write to {first}</button></div></div>\
        <section><h2>Courses by {first}</h2>{}</section></main>",
        face(teacher, " large"),
        text(&teacher["craft"]),
        text(&teacher["name"]),
        paragraphs(&teacher["bio"]),
        cards_html(&props["courses"]),
    );
    (teacher["name"].as_str().unwrap_or("").to_owned(), html)
}

fn checkout_html(props: &Value) -> (String, String) {
    let course = &props["course"];
    let ways = each(&props["cards"], |n, card| {
        let picked = if n == 0 { " checked" } else { "" };
        format!(
            "<label><input type=\"radio\" name=\"card\" value=\"{}\"{picked}/><b>{}</b><span>Expires {}</span></label>",
            text(&card["id"]),
            text(&card["name"]),
            text(&card["expires"])
        )
    });
    let total = price(course);
    let html = format!(
        "{MAIN} class=\"page\"><h1>Checkout</h1><div class=\"split\"><form class=\"stack\"><fieldset class=\"ways\"><legend>Pay with</legend>{ways}</fieldset>\
        <label class=\"tick\"><input type=\"checkbox\" name=\"terms\" required/> I have read the terms and I may return the course within 14 days.</label><button class=\"button\">Pay {total}</button></form>\
        <aside class=\"offer\">{}<div><h2>{}</h2><p>{} in {} with {}</p><dl><div><dt>Course</dt><dd>{total}</dd></div><div class=\"total\"><dt>Total</dt><dd>{total}</dd></div></dl></div></aside></div></main>",
        cover(course),
        text(&course["title"]),
        many(number(&course["count"]), "lesson"),
        length(number(&course["minutes"])),
        text(&course["teacher"]["name"]),
    );
    ("Checkout".to_owned(), html)
}

fn learn_html(props: &Value) -> (String, String) {
    let rows = |finished: bool| {
        each(&props["courses"], |_, course| {
            let (done, all) = (number(&course["done"]), number(&course["count"]));
            if (done == all) != finished {
                return String::new();
            }
            let (slug, title) = (text(&course["slug"]), text(&course["title"]));
            let then = match finished {
                true => format!("<a class=\"button light\" href=\"/courses/{slug}\">Look back</a>"),
                false => format!(
                    "<a class=\"button\" href=\"/courses/{slug}/lessons/{}\">Continue</a><p class=\"small\">{}</p>",
                    text(&course["next"]["slug"]),
                    text(&course["next"]["title"])
                ),
            };
            format!(
                "<li>{}<div><h3><a href=\"/courses/{slug}\">{title}</a></h3><p>{}</p><progress value=\"{done}\" max=\"{all}\" aria-label=\"Lessons done in {title}\"></progress><p class=\"small\">{done} of {all} lessons done</p></div><div class=\"then\">{then}</div></li>",
                cover(course),
                text(&course["teacher"]["name"])
            )
        })
    };
    let open = match rows(false) {
        rows if rows.is_empty() => "<div class=\"empty\"><p>Nothing open at the moment. <a href=\"/courses\">Find a course</a></p></div>".to_owned(),
        rows => format!("<ul class=\"desk\">{rows}</ul>"),
    };
    let finished = match rows(true) {
        rows if rows.is_empty() => rows,
        rows => format!("<section><h2>Finished</h2><ul class=\"desk\">{rows}</ul></section>"),
    };
    let html = format!(
        "{MAIN} class=\"page\"><h1>Good to see you, {}</h1><section><h2>On your desk</h2>{open}</section>{finished}</main>",
        first_name(&props["viewer"]["name"])
    );
    ("My courses".to_owned(), html)
}

fn account_html(props: &Value) -> (String, String) {
    let profile = &props["profile"];
    let goals = [
        ("30", "Half an hour"),
        ("60", "One hour"),
        ("120", "Two hours"),
        ("240", "Four hours"),
    ];
    let goals: String = goals
        .iter()
        .map(|(key, name)| {
            let picked = if profile["goal"] == *key {
                " selected"
            } else {
                ""
            };
            format!("<option value=\"{key}\"{picked}>{name}</option>")
        })
        .collect();
    let html = format!(
        "{MAIN} class=\"page narrow\"><h1>Account</h1><form class=\"stack\"><label>Name<input name=\"name\" required maxlength=\"60\" autocomplete=\"name\" value=\"{}\"/></label>\
        <label>About you<textarea name=\"about\" rows=\"3\" maxlength=\"300\">{}</textarea></label>\
        <label>Time you want to give each week<select name=\"goal\">{goals}</select></label>\
        <label class=\"tick\"><input type=\"checkbox\" name=\"reminders\"{}/> Remind me by email when I have not read for a week</label><button class=\"button\">Save changes</button></form>\
        <section class=\"leaving\"><h2>Close account</h2><p>You lose your courses and your place in them. This cannot be undone.</p><a class=\"button light\" href=\"/account/close\">Close my account</a></section></main>",
        text(&profile["name"]),
        text(&profile["about"]),
        if profile["reminders"] == true {
            " checked"
        } else {
            ""
        },
    );
    ("Account".to_owned(), html)
}

fn closing_html(_: &Value) -> (String, String) {
    let html = format!(
        "{MAIN} class=\"page narrow\"><h1>Close your account</h1><p class=\"lead\">Your courses and your place in them are deleted at once. Nobody can bring them back.</p>\
        <form class=\"stack\"><label>Type your email to confirm<input type=\"email\" name=\"email\" required autocomplete=\"off\"/></label><p class=\"ways\"><button class=\"button danger\" disabled>Close my account for good</button><a class=\"quiet\" href=\"/account\">Keep it</a></p></form></main>"
    );
    ("Close account".to_owned(), html)
}

fn gate_html(_: &Value) -> (String, String) {
    let html = format!(
        "{MAIN} class=\"page gate\"><form class=\"stack\"><h1>Log in</h1><label>Email<input type=\"email\" name=\"email\" required autocomplete=\"username\"/></label>\
        <label>Password<input type=\"password\" name=\"password\" required autocomplete=\"current-password\"/></label><button class=\"button wide\">Log in</button>\
        <p class=\"demo\">Demo account<b>{}</b>Password<b>{}</b></p></form></main>",
        DEMO.0, DEMO.1
    );
    ("Log in".to_owned(), html)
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

    fn call(
        state: &Mutex<State>,
        method: &str,
        target: &str,
        headers: &str,
        text: &str,
    ) -> Response {
        testkit::call::<Academy>(state, method, target, None, headers, text)
    }

    fn cookie() -> String {
        Academy::credentials("", "", ("", "", ""))
    }

    /// A call of an action by a reader who is signed in.
    fn act(state: &Mutex<State>, target: &str, id: &str, text: &str) -> (Response, Value) {
        let headers = format!("{}Next-Action: {id}\r\n", cookie());
        let answer = call(state, "POST", target, &headers, text);
        let result = result(&answer);
        (answer, result)
    }

    /// The row that row 0 of an answer names.
    fn result(answer: &Response) -> Value {
        let text = String::from_utf8_lossy(&answer.body).into_owned();
        text.lines()
            .find_map(|line| line.strip_prefix("1:"))
            .and_then(|row| serde_json::from_str(row).ok())
            .unwrap_or_default()
    }

    fn props(state: &Mutex<State>, page: &str, headers: &str) -> Value {
        let target = format!("/_next/data/{}/{page}.json", build());
        let answer = call(
            state,
            "GET",
            &target,
            &format!("{headers}X-Nextjs-Data: 1\r\n"),
            "",
        );
        body(&answer)["pageProps"].clone()
    }

    fn header<'a>(answer: &'a Response, name: &str) -> Option<&'a str> {
        let found = answer.headers.iter().find(|(key, _)| *key == name);
        found.map(|(_, value)| value.as_str())
    }

    #[test]
    fn the_key_agrees_with_the_copy() {
        truth::check::<Academy>(Academy::KEY).unwrap_or_else(|problems| panic!("{problems:#?}"));
    }

    #[test]
    fn a_document_holds_the_data_that_the_data_route_of_its_page_gives() {
        let state = Mutex::new(State::default());
        let answer = call(&state, "GET", "/courses/bread-and-time", "", "");
        let html = String::from_utf8_lossy(&answer.body).into_owned();
        assert!(html.contains("<h1>Bread and time</h1>"));
        let inline = html
            .split_once("type=\"application/json\">")
            .and_then(|(_, rest)| rest.split_once("</script>"))
            .and_then(|(json, _)| serde_json::from_str::<Value>(json).ok())
            .expect("the data of the page");
        assert_eq!(inline["page"], "/courses/[slug]");
        assert_eq!(
            inline["props"]["pageProps"],
            props(&state, "courses/bread-and-time", "")
        );
        // Without the header or with the id of another build there is no data.
        let path = |build: &str| format!("/_next/data/{build}/courses/bread-and-time.json");
        assert_eq!(call(&state, "GET", &path(build()), "", "").status, 400);
        let old = call(&state, "GET", &path("old"), "X-Nextjs-Data: 1\r\n", "");
        assert_eq!(old.status, 404);
    }

    #[test]
    fn a_document_says_whether_its_page_has_a_data_route() {
        let state = Mutex::new(State::default());
        let headers = format!("{}X-Nextjs-Data: 1\r\n", cookie());
        for (page, target, reader) in [
            ("/learn", "learn", cookie()),
            ("/account/close", "account/close", cookie()),
            ("/login", "login", String::new()),
        ] {
            let html = call(&state, "GET", page, &reader, "").body;
            let says = String::from_utf8_lossy(&html).contains("\"gssp\":true");
            let target = format!("/_next/data/{}/{target}.json", build());
            let has = call(&state, "GET", &target, &headers, "").status == 200;
            assert_eq!(says, has, "{page}");
        }
    }

    #[test]
    fn no_course_shows_a_review_twice_and_its_rating_is_their_mean() {
        for course in &CONTENT.courses {
            let rows = reviews_of(course);
            let names: std::collections::BTreeSet<String> =
                rows.iter().map(|row| text(&row["name"])).collect();
            assert_eq!(names.len(), course.reviews, "{}", course.slug);
            let stars: f64 = rows.iter().filter_map(|row| row["stars"].as_f64()).sum();
            let mean = stars / rows.len().max(1) as f64;
            assert!((rating(course) - mean).abs() <= 0.051, "{}", course.slug);
        }
    }

    #[test]
    fn a_locked_lesson_sends_a_stranger_to_the_login_and_a_member_to_the_course() {
        let state = Mutex::new(State::default());
        let target = "/courses/bread-and-time/lessons/mixing-and-resting";
        let stranger = call(&state, "GET", target, "", "");
        assert_eq!(stranger.status, 303);
        let login = format!("/login?next={target}");
        assert_eq!(header(&stranger, "location"), Some(login.as_str()));
        let member = call(&state, "GET", target, &cookie(), "");
        assert_eq!(header(&member, "location"), Some("/courses/bread-and-time"));
        let data = props(&state, &target[1..], "");
        assert_eq!(data["__N_REDIRECT"], login.as_str());
        // The first lesson is open to everybody.
        let open = "/courses/bread-and-time/lessons/a-living-starter";
        assert_eq!(call(&state, "GET", open, "", "").status, 200);
    }

    #[test]
    fn the_login_sets_a_cookie_that_no_script_reads_and_leads_back_to_a_page_of_the_site() {
        let state = Mutex::new(State::default());
        let enter = |target: &str, password: &str| {
            let (_, _, headers, body) = Academy::sign_in(DEMO.0, password);
            call(&state, "POST", target, &headers, &body)
        };
        let wrong = enter("/login", "nope");
        assert_eq!((wrong.status, wrong.headers.len()), (200, 0));
        assert_eq!(result(&wrong)["ok"], false);
        let right = enter("/login?next=/account", DEMO.1);
        assert!(header(&right, "set-cookie").is_some_and(|cookie| cookie.ends_with("HttpOnly")));
        assert_eq!(header(&right, "x-action-redirect"), Some("/account"));
        assert_eq!(result(&right)["viewer"]["name"], DEMO.2);
        let foreign = [
            "//other.test",
            "/%5Cother.test",
            "https://other.test",
            "/%0D%0ASet-Cookie:x",
        ];
        for foreign in foreign {
            let answer = enter(&format!("/login?next={foreign}"), DEMO.1);
            assert_eq!(header(&answer, "x-action-redirect"), Some("/learn"));
        }
    }

    #[test]
    fn progress_only_grows_and_opens_the_next_lesson() {
        let state = Mutex::new(State::default());
        let lesson = "/courses/bookbinding-by-hand/lessons/folding-signatures";
        let next = || props(&state, "courses/bookbinding-by-hand", &cookie())["place"].clone();
        assert_eq!(next(), json!({ "done": 1, "next": "folding-signatures" }));
        assert_eq!(act(&state, lesson, PROGRESS, "[4]").1["reached"], 4);
        assert_eq!(act(&state, lesson, PROGRESS, "[1]").1["reached"], 4);
        assert_eq!(act(&state, lesson, PROGRESS, "[900]").1["reached"], 4);
        assert_eq!(next(), json!({ "done": 2, "next": "sewing-on-tapes" }));
        // An action id of another page is not known here.
        assert_eq!(act(&state, lesson, ENROLL, "[4]").0.status, 404);
    }

    #[test]
    fn a_paid_course_cannot_be_enrolled_in_and_opens_once_it_is_bought() {
        let state = Mutex::new(State::default());
        let (course, lesson) = (
            "/courses/bread-and-time",
            "/courses/bread-and-time/lessons/mixing-and-resting",
        );
        assert_eq!(act(&state, course, ENROLL, "[]").1["ok"], false);
        assert_eq!(call(&state, "GET", lesson, &cookie(), "").status, 303);
        let order = r#"{"1_card":"card_4242","1_terms":"on","1_gift":"winter-30","0":"[]"}"#;
        let (answer, paid) = act(&state, "/checkout/bread-and-time", BUY, order);
        assert_eq!(paid["paid"], 15);
        assert_eq!(header(&answer, "x-action-redirect"), Some(course));
        assert_eq!(call(&state, "GET", lesson, &cookie(), "").status, 200);
        let again = act(&state, "/checkout/bread-and-time", BUY, order);
        assert_eq!(again.1["ok"], false);
    }

    #[test]
    fn a_closed_account_is_gone() {
        let state = Mutex::new(State::default());
        let other = r#"{"1_email":"other@example.test","0":"[]"}"#;
        assert_eq!(act(&state, "/account/close", CLOSE, other).1["ok"], false);
        assert_eq!(call(&state, "GET", "/learn", &cookie(), "").status, 200);
        let mine = other.replace("other@", "demo@");
        assert_eq!(act(&state, "/account/close", CLOSE, &mine).1["ok"], true);
        assert_eq!(call(&state, "GET", "/learn", &cookie(), "").status, 303);
        let (method, target, headers, body) = Academy::sign_in(DEMO.0, DEMO.1);
        let back = call(&state, method, &target, &headers, &body);
        assert_eq!(result(&back)["message"], "This account is closed.");
    }

    #[test]
    fn the_pages_of_the_catalog_hold_every_course_once() {
        let state = Mutex::new(State::default());
        let slugs = |query: &str| -> Vec<String> {
            let answer = call(&state, "GET", &format!("/courses.json?{query}"), "", "");
            let rows = body(&answer)["courses"]
                .as_array()
                .cloned()
                .expect("a list");
            rows.iter().map(|row| text(&row["slug"])).collect()
        };
        let mut all: Vec<String> = ["1", "2", "3"]
            .iter()
            .flat_map(|page| slugs(&format!("page={page}")))
            .collect();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), CONTENT.courses.len());
        assert_eq!(slugs("topic=music&price=free"), ["reading-music"]);
        assert!(slugs("topic=craft&level=advanced").is_empty());
    }

    #[test]
    fn a_certificate_is_a_pdf_whose_table_points_at_its_objects() {
        let state = Mutex::new(State::default());
        let get = |slug: &str| {
            let target = format!("/certificates/{slug}.pdf");
            call(&state, "GET", &target, &cookie(), "")
        };
        assert_eq!(get("bookbinding-by-hand").status, 409);
        let file = String::from_utf8(get("a-short-history-of-maps").body).expect("a text PDF");
        let table = file.split_once("65535 f \n").expect("a table").1;
        for (n, row) in table.lines().take(5).enumerate() {
            let at: usize = row[..10].parse().expect("an offset");
            assert!(file[at..].starts_with(&format!("{} 0 obj", n + 1)));
        }
    }
}
