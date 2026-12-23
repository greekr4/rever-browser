//! The tracker copy: a team issue tracker. One GraphQL URL answers every call: alone, in
//! a batch, by the hash of its query or as a subscription over server sent events.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use crate::{
    http::Request,
    site::{Call, Fail, Handler, Page, Route, Site, Static},
};

/// The one account: email, password and its place in `PEOPLE`.
const DEMO: (&str, &str, usize) = ("demo@example.test", "demo-pass", 0);
/// Every copy binds the same host so the cookie has a name of its own.
const COOKIE: &str = "trk_sid";
const SESSION: &str = "f3k9Q2vYx7LmT0sBnR5uWz8c";

const WORKSPACE: (&str, &str) = ("wsp_larkfield", "Larkfield");

/// The clock of the workspace: 2026-12-08T09:30:00Z. It stands still so that every run
/// sees the same data.
const NOW: i64 = 1_796_722_200_000;
const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;

/// The running cycle and its first day: 2026-11-30T00:00:00Z. A cycle takes two weeks.
const CYCLE: i64 = 24;
const CYCLE_START: i64 = 1_795_996_800_000;

/// The hash of `src/queries/insights.graphql`. The page sends it in place of the query.
const INSIGHTS: &str = "23dcc94e76dab6f35873946ce7ced3519938fc16fd5741f196c1a857ef796ed8";

/// How long a stream stays open: a sign of life every 15 seconds.
const BEATS: usize = 16;

/// Id, name, colour of the picture, role, hours since the last visit.
const PEOPLE: [(&str, &str, &str, &str, i64); 8] = [
    ("robin", "Robin Vale", "#8a2f62", "Admin", 0),
    ("mira", "Mira Holm", "#2f6f8f", "Admin", 1),
    ("jonas", "Jonas Fenn", "#5b7a2e", "Member", 2),
    ("ada", "Adaeze Cole", "#b0562a", "Member", 1),
    ("teo", "Teo Marsh", "#4a5a9a", "Member", 5),
    ("ines", "Ines Karlow", "#2c8073", "Member", 3),
    ("sami", "Sami Rook", "#8a6a1f", "Member", 26),
    ("wren", "Wren Abbey", "#6b4a86", "Guest", 50),
];

/// Id, name, first free number and what the team works on.
const TEAMS: [(&str, &str, u32, &str); 3] = [
    ("PLT", "Platform", 249, PLATFORM),
    ("MOB", "Mobile", 172, MOBILE),
    ("WEB", "Web", 204, WEB),
];

/// In the order a list shows them.
const STATES: [(&str, &str); 6] = [
    ("progress", "In progress"),
    ("review", "In review"),
    ("todo", "Todo"),
    ("backlog", "Backlog"),
    ("done", "Done"),
    ("canceled", "Canceled"),
];

/// The columns of the board from left to right.
const COLUMNS: [&str; 5] = ["backlog", "todo", "progress", "review", "done"];

const PRIORITIES: [&str; 5] = ["No priority", "Urgent", "High", "Medium", "Low"];

const LABELS: [(&str, &str, &str); 9] = [
    ("bug", "Bug", "#c2453b"),
    ("feature", "Feature", "#8a2f62"),
    ("improvement", "Improvement", "#3c7fb1"),
    ("design", "Design", "#c27c0e"),
    ("speed", "Performance", "#5a8f3c"),
    ("security", "Security", "#46525f"),
    ("access", "Accessibility", "#2b8f8a"),
    ("billing", "Billing", "#9a6b3f"),
    ("docs", "Docs", "#8b8794"),
];

/// Title, labels, state, priority, assignee and what is known about it. The newest first.
const PLATFORM: &str = "
Refund emails go out twice when a payment is retried|bug billing|progress|1|mira|The payment worker runs again after a timeout and nothing marks the mail as sent. The second run finds the refund and writes to the member again.
Door codes stay valid after a booking is canceled|bug security|review|1|jonas|A member canceled at noon and the code still opened the door at three. The lock keeps its own list and only asks for a new one at midnight.
Move booking locks from memory to the database|improvement|progress|2|ada|Two servers can hand out the same bench when each of them holds a lock of its own.
Rate limit the public availability search|security|todo|2|robin|One reseller asks for every bench every second. The search should slow a caller down after 60 calls a minute.
Nightly export misses bookings that cross midnight|bug|todo|2|teo|The export cuts at the start of the day and drops what began before it. Accounting adds these rows by hand.
Let workshops set opening hours per bench|feature|progress|3|ines|The kiln needs a day to cool so it opens later than the rest of the workshop.
Calendar feed shows the wrong week after a clock change|bug|review|2|sami|The feed writes local times without their zone. Phones then guess the zone and guess wrong twice a year.
Keep an audit log of door openings|feature security|todo|3|jonas|Workshops want to see who opened a door and when. Insurance asks for the last 90 days.
Reminder job takes 40 minutes on Mondays|speed|todo|3|ada|It loads every member to find the few who have a booking.
Split the invoice service from the booking service|improvement|backlog|3|-|A slow invoice run holds up new bookings today.
Retry webhooks with a growing pause|improvement|done|3|teo|A partner that is down for a minute lost every message of that minute.
Tax rate is missing on invoices to other countries|bug billing|done|1|mira|The rate table only knows the home country so the line stays empty.
Seat count drifts after a class is moved|bug|progress|2|teo|Moving a class copies the seats and forgets the ones that were given back.
Import members from a spreadsheet|feature|backlog|2|ines|New workshops arrive with a list of a few hundred people. Support types them in today.
Rotate the keys of the door gateway|security|review|2|jonas|The keys are two years old and one of them was on a laptop that got lost.
Archive bookings older than three years|speed|backlog|4|-|The table holds eleven million rows and most of them are never read.
Waiting list skips people with two bookings|bug|done|2|sami|The list drops a person who already holds a bench on the same day even when the times do not touch.
Group invoices by month for schools|feature billing|backlog|3|mira|Schools book for whole classes and want one invoice and not forty.
Log which rule refused a booking|improvement|done|3|ada|Support cannot tell a member why a bench was refused.
Allow a deposit for expensive machines|feature billing|todo|2|mira|The laser cutter needs a deposit that goes back a day after the booking.
Availability search is slow for large workshops|speed|done|1|ada|A workshop with 80 benches waited four seconds. The search read each bench on its own.
Send door codes by text message|feature|canceled|4|-|The app shows the code now and few people asked for this.
Health check answers before the database is ready|bug|done|3|teo|A new server took calls for two seconds that it could not answer.
Store card data only at the payment provider|security billing|done|1|jonas|We kept the last four digits in our own tables. The provider gives them on request.
Clean up unused feature switches|improvement|backlog|4|-|There are 34 switches and 19 of them were never turned off.
Report of canceled bookings per bench|feature|backlog|3|robin|Workshops want to know which benches people give up on.
Bookings fail when the note holds an emoji|bug|done|2|sami|An old column cannot store it and the whole booking is refused.
Write down how the lock service recovers|docs|todo|4|jonas|Only two people know what to do when a door stops answering.
Send receipts in the language of the member|improvement billing|done|3|mira|Receipts were always in English.
Alert when the payment queue grows|improvement|backlog|2|ada|Last month 300 payments waited for an hour before somebody saw it.
Remove the old booking tables|improvement|canceled|4|-|The archive needs them for one more year.
Backups run during the busiest hour|speed|done|2|teo|The backup started at six in the evening in the largest region.
Members can hold more benches than their plan allows|bug|done|2|sami|The check ran on the page and not on the server.
Give each workshop its own mail sender|feature|backlog|4|-|Replies land in our inbox and we send them on by hand.
Test the restore of a backup every month|security|backlog|2|jonas|The last full test was in spring.
Price rules for evenings and weekends|feature billing|todo|3|ines|Workshops use two price lists today and switch them by hand on Fridays.
";
const MOBILE: &str = "
Door button stays grey when the phone was offline|bug|progress|1|wren|The app checks the booking once at the start and never again when the network comes back.
Scan a bench code to start a session|feature|progress|2|sami|A sticker on the bench opens the session so nobody types a number with wet hands.
Booking list jumps to the top after a refresh|bug|review|2|wren|Pulling down brings new data and loses the place in the list.
Dark theme for the booking flow|design|todo|3|ines|The workshop is dark in the evening and the white screen blinds people.
Offer the next free slot when a bench is taken|feature|todo|2|robin|People leave the app when the slot they want is gone.
Push message arrives after the booking started|bug|progress|2|sami|The message waits for the phone to wake up. It should go out ten minutes earlier.
Larger touch targets on the calendar|access design|review|3|wren|Days are 28 points wide and easy to miss.
Show the way to the entrance|feature|backlog|3|-|Three workshops share a yard and people ring at the wrong door.
App start takes three seconds on older phones|speed|todo|2|wren|Half of the time goes into fonts that only one screen uses.
Read the calendar aloud in a sensible order|access|todo|2|ines|The reader goes through all Mondays first and then all Tuesdays.
Add a booking to the phone calendar|feature|done|3|sami|People copy the time by hand and get it wrong.
Photo of a broken tool turns sideways|bug|done|3|wren|The upload drops the note that says how the phone was held.
Extend a running session from the lock screen|feature|backlog|2|-|Hands are full of clay when the time runs out.
Session timer drifts when the app sleeps|bug|done|1|sami|The timer counted ticks and not the time that passed.
Remember the last workshop|improvement|done|3|wren|Most people only ever use one.
Share a booking with a friend|feature|backlog|3|robin|Two people often work at one bench and only one of them gets the code.
Text is cut off with a large font size|access bug|done|2|ines|The price sits on one line and has no room to grow.
Pay with a saved card in one tap|feature billing|backlog|2|-|Repeat members type the same security code each time.
Crash when a workshop has no photo|bug|done|1|wren|The list expects at least one picture.
Test build for every change|improvement|done|3|sami|Designers waited a day to see a change on a phone.
Switch between two accounts|feature|canceled|4|-|Very few people asked and a second sign in works.
Haptic feedback when a door opens|design|backlog|4|ines|It is loud in there and people do not hear the lock.
Keep typed notes when a call comes in|bug|done|2|wren|The form starts again when the app comes back to the front.
Tablet layout for the front desk|feature design|backlog|3|-|Six workshops use the phone app on a tablet at the desk.
Map shows closed workshops|bug|done|3|sami|A workshop that closed in summer still had a pin.
Ask for a rating after the third visit|feature|canceled|4|-|We ask by mail and that is enough.
Loading state for the door button|design|done|3|ines|Nothing moved for two seconds and people pressed again.
Update the privacy notes in both stores|docs|todo|2|robin|The text still names a tool that we removed in June.
";
const WEB: &str = "
Checkout button hides behind the cookie notice|bug|progress|1|teo|On small screens the notice covers the last step of a booking.
Drag a booking to another bench|feature|progress|2|robin|The front desk moves about 20 bookings a day through three screens.
Week view for the front desk|feature design|review|2|ines|The desk prints the week every Monday because the page only shows one day.
Filters forget their values after going back|bug|todo|2|-|The filters live in the page and not in its address.
Speed up the first load of the workshop page|speed|progress|2|wren|The page loads every photo at full size before the first word shows.
Focus gets lost when a dialog closes|access bug|review|2|ines|Keyboard users land at the top of the page after each dialog.
Price table for plans|design billing|todo|3|ines|People ask support which plan holds the laser cutter.
Bulk edit opening hours|feature|backlog|2|-|A holiday means changing 40 benches one after the other.
Empty state for a new workshop|design|todo|3|robin|The first page after a sign up is a white table without a hint.
Form loses the phone number of the member|bug|done|1|teo|The field had a new name and the server still read the old one.
Better contrast for disabled buttons|access design|done|3|ines|The grey on grey is close to invisible on old screens.
Copy last week into this week|feature|backlog|3|robin|Classes repeat and the desk types them again.
Export the member list|feature|todo|3|teo|Workshops need the list for their yearly report.
Tooltips cover the row below|bug|done|4|wren|The hint opens downward and hides what people want to click.
Show who changed a booking|feature|backlog|2|-|Two people at the desk undo the work of each other.
Search finds nothing with a trailing space|bug|done|2|teo|Copied names often end with a space.
Print view for the day plan|feature|done|3|wren|Staff without a phone need the plan on paper.
Replace the old date picker|improvement|progress|3|wren|It is the last part that needs the old library.
Undo for canceled bookings|feature|backlog|2|robin|A slip costs the member the bench when somebody else is faster.
Sign up form asks for too much|design|done|2|ines|Half of the people stop at the address.
Page title is the same everywhere|access|done|3|teo|Ten open tabs all read the same.
Move help texts out of the code|docs|backlog|4|-|Support wants to fix a typo without a release.
Colour codes for class types|design|canceled|4|-|The labels do the same job and also work in print.
Table header scrolls away|improvement|done|3|wren|Nobody knows which column is which after a screen of rows.
Warn before leaving an unsaved form|improvement|backlog|3|-|A click on the logo throws away ten minutes of typing.
Photos load in the wrong order|bug|done|3|teo|The gallery shows them in the order they arrive.
Invite staff by mail|feature|done|2|robin|Owners shared one password with the whole desk.
Status page for door problems|feature|backlog|2|jonas|Workshops call us to ask if it is only them.
Session ends in the middle of a checkout|bug security|todo|1|jonas|The session counts from the sign in and not from the last click.
Replace pictures of text with text|access|backlog|3|ines|The opening hours of nine workshops are photos.
";

const FACTS: [&str; 5] = [
    "It started with the last release",
    "Support has a list of the workshops that wrote in",
    "It does not happen on the demo workshop",
    "A restart hides it for about a day",
    "The logs show it at least twice a week",
];

const GOALS: [&str; 5] = [
    "It works for owners with more than one workshop",
    "Support has a short note about it",
    "Nothing changes for members who do not use it",
    "The front desk tried it for a week",
    "There is a way to switch it off",
];

const REMARKS: [&str; 14] = [
    "I can reproduce this with the data of last week. It takes two tries.",
    "A first version is up. Please look at the empty state.",
    "Can we split this? The first half would already help the front desk.",
    "I talked to three workshops. All of them expect it on the day view too.",
    "This touches the same code as the lock change. I would wait for that one.",
    "The numbers look right now. I compared them with the export of last month.",
    "Works for me on the slow phone as well.",
    "I left two notes on the change. Nothing that blocks it.",
    "Support got another mail about this today.",
    "Let us keep the old way for one more release and then remove it.",
    "Good find. I had the wrong table in mind.",
    "Who can test this with a real door?",
    "I moved the text into the shared file so the other teams can use it.",
    "This is smaller than I thought. It should be done tomorrow.",
];

/// What others do while somebody looks: issue, person, what they do and with what. Every
/// stream sends the next three.
const LIVE: [(&str, usize, &str, &str); 12] = [
    ("PLT-246", 2, "state", "done"),
    (
        "PLT-248",
        4,
        "comment",
        "The second run has no way to know that the first one finished. A mark on the refund row would do.",
    ),
    ("PLT-236", 4, "state", "progress"),
    ("PLT-228", 5, "assignee", "ines"),
    ("PLT-242", 3, "state", "review"),
    (
        "PLT-248",
        1,
        "comment",
        "Agreed. I will add the mark and send a test refund before lunch.",
    ),
    ("MOB-165", 7, "state", "done"),
    ("WEB-197", 5, "state", "done"),
    ("PLT-224", 3, "state", "progress"),
    (
        "WEB-201",
        1,
        "comment",
        "The desk in the north workshop would like to try this on Thursday.",
    ),
    ("PLT-230", 6, "state", "done"),
    ("MOB-171", 7, "state", "review"),
];

/// What waits for the account: issue, person, reason, hours ago, still new, text.
const INBOX: [(&str, usize, &str, i64, bool, &str); 12] = [
    ("PLT-240", 3, "assigned", 1, true, ""),
    (
        "WEB-201",
        1,
        "mentioned",
        2,
        true,
        "@robin can the desk take a move back? They asked me twice today.",
    ),
    (
        "PLT-248",
        7,
        "commented",
        4,
        true,
        "Two members in our workshop got the refund mail three times.",
    ),
    ("MOB-159", 6, "assigned", 6, true, ""),
    ("PLT-246", 2, "moved", 19, true, "In review"),
    (
        "WEB-179",
        5,
        "commented",
        22,
        false,
        "I drew three versions of the first page. The second one is the calm one.",
    ),
    (
        "WEB-149",
        4,
        "mentioned",
        27,
        false,
        "@robin undo needs a hold on the bench. Is five minutes enough?",
    ),
    ("PLT-174", 1, "assigned", 30, false, ""),
    ("WEB-125", 1, "moved", 47, false, "Done"),
    (
        "MOB-127",
        7,
        "commented",
        52,
        false,
        "The code should end with the booking and not with the day.",
    ),
    ("MOB-91", 3, "assigned", 73, false, ""),
    ("WEB-171", 7, "moved", 96, false, "Backlog"),
];

#[derive(Clone)]
struct Issue {
    id: String,
    team: usize,
    title: String,
    description: String,
    state: usize,
    priority: usize,
    assignee: Option<usize>,
    creator: usize,
    labels: Vec<usize>,
    estimate: Option<i64>,
    cycle: Option<i64>,
    created: i64,
    updated: i64,
    comments: Vec<Value>,
    activity: Vec<Value>,
}

/// Everything a run can change. Fresh data is the same for every run.
pub struct State {
    /// In the order of the board. An issue that moves changes its place.
    issues: Vec<Issue>,
    /// The next number of each team.
    next: [u32; 3],
    /// Which entries of `INBOX` were read.
    read: Vec<bool>,
    settings: Value,
    /// How many entries of `LIVE` happened.
    live: usize,
    comments: usize,
    deleted: bool,
}

impl Default for State {
    fn default() -> Self {
        let issues = TEAMS
            .iter()
            .enumerate()
            .flat_map(|(team, (key, _, next, text))| {
                text.trim()
                    .lines()
                    .enumerate()
                    .filter_map(move |(row, line)| written(team, key, *next, row, line))
            });
        let mut issues: Vec<Issue> = issues.collect();
        tell(&mut issues);
        Self {
            issues,
            next: TEAMS.map(|team| team.2),
            read: INBOX.iter().map(|item| !item.4).collect(),
            settings: json!({ "assigned": true, "commented": true, "moved": false, "digest": "daily" }),
            live: 0,
            comments: 900,
            deleted: false,
        }
    }
}

pub struct Tracker;
impl Site for Tracker {
    type State = State;
    const NAME: &'static str = "tracker";
    const PORT: u16 = 8211;
    const FILES: &'static [Static] =
        include!("../../../test-fixtures/api-scan-sites/tracker/files.rs");
    const PAGES: &'static [Page<State>] = &[
        Page::shell("/team/{team}/board", "/team/PLT/board"),
        Page::shell("/team/{team}/list", "/team/PLT/list"),
        Page::shell("/team/{team}/cycles", "/team/PLT/cycles"),
        Page::shell("/issues", "/issues"),
        Page::shell("/issue/{id}", "/issue/PLT-248"),
        Page::shell("/inbox", "/inbox"),
        Page::shell("/insights", "/insights"),
        Page::shell("/settings", "/settings"),
        Page::shell("/login", "/login"),
    ];
    const ROUTES: &'static [Route<State>] = &[
        ask("Viewer", viewer),
        ask("Workspace", workspace),
        ask("Board", board).body(&[("team", "string"), ("filter", "?object")]),
        ask("IssueList", issue_list).body(&[
            ("team", "?string"),
            ("filter", "?object"),
            ("first", "integer"),
            ("after", "?string"),
        ]),
        ask("Issue", issue).body(&[("id", "string")]),
        ask("Cycles", cycles).body(&[("team", "string")]),
        ask("Insights", insights)
            .persisted(INSIGHTS)
            .body(&[("team", "?string"), ("weeks", "integer")]),
        ask("SearchIssues", search).body(&[("text", "string"), ("first", "integer")]),
        ask("Inbox", inbox).for_user(),
        ask("Settings", settings).for_user(),
        ask("SignIn", sign_in).body(&[("email", "string"), ("password", "string")]),
        ask("SignOut", sign_out).for_user(),
        ask("CreateIssue", create_issue)
            .for_user()
            .body(&[("input", "object")]),
        ask("UpdateIssue", update_issue)
            .for_user()
            .body(&[("id", "string"), ("input", "object")]),
        ask("AddComment", add_comment)
            .for_user()
            .body(&[("issue", "string"), ("body", "string")]),
        ask("MarkRead", mark_read)
            .for_user()
            .body(&[("ids", "[string]")]),
        ask("UpdateSettings", update_settings)
            .for_user()
            .body(&[("input", "object")]),
        ask("DeleteWorkspace", delete_workspace)
            .for_user()
            .body(&[("name", "string")]),
        ask("ExportIssues", export_issues)
            .for_user()
            .body(&[("team", "?string"), ("filter", "?object")]),
        ask("MergeIssues", merge_issues)
            .for_user()
            .body(&[("into", "string"), ("ids", "[string]")]),
        ask("Webhooks", webhooks).for_user(),
        Route::get("/graphql", workspace_events)
            .operation("WorkspaceEvents")
            .body(&[("workspace", "string")])
            .stream(),
    ];
    const KEY: &'static str =
        include_str!("../../../test-fixtures/api-scan-sites/tracker/ground-truth.json");
    const WALK: Option<&'static str> = Some(include_str!(
        "../../../test-fixtures/api-scan-sites/tracker/walk.txt"
    ));

    fn caller(request: &Request) -> Option<Value> {
        (request.cookie(COOKIE)? == SESSION).then(|| json!({ "sub": DEMO.0, "role": "user" }))
    }

    fn sign_in(user: &str, password: &str) -> (&'static str, String, String, String) {
        let body = json!({
            "operationName": "SignIn",
            "query": "mutation SignIn",
            "variables": { "email": user, "password": password },
        });
        (
            "POST",
            "/graphql".to_owned(),
            String::new(),
            body.to_string(),
        )
    }

    fn credentials(_: &str, _: &str, _: (&str, &str, &str)) -> String {
        format!("Cookie: {COOKIE}={SESSION}\r\n")
    }
}

/// One operation of the shared URL.
const fn ask(name: &'static str, handler: Handler<State>) -> Route<State> {
    Route::post("/graphql", handler).operation(name)
}

type Answer = Result<Value, Fail>;

/// A number from 0 to 1 that only depends on its seed.
fn noise(seed: u64) -> f64 {
    let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
}

/// A whole number below `most` that only depends on its seed.
fn pick(seed: u64, most: usize) -> usize {
    (noise(seed) * most as f64) as usize
}

fn refuse(code: &str) -> Fail {
    Fail::new(422, code)
}

fn person_at(id: &str) -> Result<usize, Fail> {
    let found = PEOPLE.iter().position(|person| person.0 == id);
    found.ok_or_else(|| refuse("unknown_person"))
}

fn state_at(id: &str) -> Result<usize, Fail> {
    let found = STATES.iter().position(|state| state.0 == id);
    found.ok_or_else(|| refuse("unknown_state"))
}

fn label_at(id: &str) -> Result<usize, Fail> {
    let found = LABELS.iter().position(|label| label.0 == id);
    found.ok_or_else(|| refuse("unknown_label"))
}

fn team_at(id: &str) -> Result<usize, Fail> {
    let found = TEAMS.iter().position(|team| team.0 == id);
    found.ok_or_else(|| Fail::not_found(id))
}

/// One line of `PLATFORM`, `MOBILE` or `WEB` as an issue. The line says what it is about
/// and the rest follows from its place.
fn written(team: usize, key: &str, next: u32, row: usize, line: &str) -> Option<Issue> {
    let mut parts = line.split('|');
    let mut part = || parts.next().unwrap_or("");
    let (title, labels, state, priority, assignee, about) =
        (part(), part(), part(), part(), part(), part());
    let number = next - 1 - row as u32 * 3 + row as u32 % 2;
    let seed = u64::from(number) * 31 + team as u64 * 7_001;
    let state = state_at(state).ok()?;
    let labels: Vec<usize> = labels
        .split(' ')
        .filter_map(|label| label_at(label).ok())
        .collect();
    let assignee = person_at(assignee).ok();
    let creator = pick(seed + 1, 7);
    let worker = assignee.unwrap_or(creator);
    let created = NOW - (row as i64 * 41 + 20) * HOUR - pick(seed + 2, 1_300) as i64 * 60_000;
    let named = STATES[state].0;
    let cycle = match named {
        "progress" | "review" => Some(CYCLE),
        "todo" if row % 3 != 1 => Some(CYCLE),
        "todo" => Some(CYCLE + 1),
        "done" if row < 24 => Some(CYCLE),
        "done" => Some(CYCLE - 1),
        _ => None,
    };
    let bug = labels.first() == Some(&0);
    let (heading, points) = match bug {
        true => ("What we know", FACTS),
        false => ("Done when", GOALS),
    };
    let first = pick(seed + 3, 5);
    let second = (first + 1 + pick(seed + 4, 4)) % 5;
    let description = format!(
        "{about}\n\n**{heading}**\n- {}\n- {}",
        points[first], points[second]
    );
    // The steps from the first day to the state it is in now.
    let mut steps = vec![(creator, "created", String::new())];
    if let Some(person) = assignee {
        steps.push((creator, "assignee", PEOPLE[person].1.to_owned()));
    }
    let passed: &[&str] = match named {
        "backlog" => &[],
        "todo" => &["Todo"],
        "progress" => &["Todo", "In progress"],
        "review" => &["In progress", "In review"],
        "done" => &["In progress", "In review", "Done"],
        _ => &["Canceled"],
    };
    steps.extend(
        passed
            .iter()
            .map(|name| (worker, "state", (*name).to_owned())),
    );
    let talk = match named {
        "backlog" | "canceled" => pick(seed + 5, 2),
        _ => 1 + pick(seed + 5, 4),
    };
    // The last step lies between a few minutes and a few days behind.
    let updated = (created + 5 * HOUR)
        .max(NOW - (row as i64 * 9 + 1) * HOUR - pick(seed + 6, 50) as i64 * 60_000)
        .min(NOW - 12 * 60_000);
    let span = updated - created;
    let count = steps.len() as i64;
    let activity = steps.into_iter().enumerate().map(|(n, (actor, kind, to))| {
        let at = created + span * n as i64 / count.max(1);
        entry(&format!("act_{number}_{n}"), kind, &to, actor, at)
    });
    let comments = (0..talk).map(|n| {
        let author = pick(seed + 20 + n as u64, 7);
        let at = created + span * (n as i64 * 2 + 1) / (talk as i64 * 2) + 9 * 60_000;
        let text = REMARKS[(pick(seed + 9, 14) + n * 5) % 14];
        remark(&format!("com_{key}{number}_{n}"), text, author, at)
    });
    Some(Issue {
        id: format!("{key}-{number}"),
        team,
        title: title.to_owned(),
        description,
        state,
        priority: priority.parse().unwrap_or(0),
        assignee,
        creator,
        labels,
        estimate: [None, Some(1), Some(2), Some(3), Some(5)][pick(seed + 8, 5)],
        cycle,
        created,
        updated,
        comments: comments.collect(),
        activity: activity.collect(),
    })
}

/// When a message of the inbox came.
fn sent(hours: i64) -> i64 {
    NOW - hours * HOUR - 7 * 60_000
}

/// Writes what the inbox tells into the issues it tells about.
fn tell(issues: &mut [Issue]) {
    for (id, who, kind, hours, _, text) in INBOX {
        let Some(issue) = issues.iter_mut().find(|issue| issue.id == id) else {
            continue;
        };
        let at = sent(hours);
        if matches!(kind, "commented" | "mentioned") {
            let name = format!("com_{}_{}", id.replace('-', ""), issue.comments.len());
            issue.comments.push(remark(&name, text, who, at));
        } else {
            let (field, to) = match kind {
                "assigned" => ("assignee", PEOPLE[DEMO.2].1),
                _ => ("state", text),
            };
            // The message is about this step and not about a second one like it.
            let steps = &mut issue.activity;
            steps.retain(|step| step["kind"] != field || step["to"] != to);
            let name = format!("act_{id}_{}", steps.len());
            steps.push(entry(&name, field, to, who, at));
        }
        issue.updated = issue.updated.max(at);
    }
}

fn person(index: usize) -> Value {
    let (id, name, color, ..) = PEOPLE[index];
    json!({ "id": id, "name": name, "color": color })
}

fn entry(id: &str, kind: &str, to: &str, actor: usize, at: i64) -> Value {
    json!({ "id": id, "kind": kind, "to": to, "at": at, "actor": person(actor) })
}

fn remark(id: &str, body: &str, author: usize, at: i64) -> Value {
    json!({ "id": id, "body": body, "createdAt": at, "author": person(author) })
}

/// The fields of the fragment `IssueCard`.
fn card(issue: &Issue) -> Value {
    json!({
        "id": issue.id,
        "title": issue.title,
        "team": TEAMS[issue.team].0,
        "state": STATES[issue.state].0,
        "priority": issue.priority,
        "estimate": issue.estimate,
        "cycle": issue.cycle,
        "updatedAt": issue.updated,
        "commentCount": issue.comments.len(),
        "assignee": issue.assignee.map(person),
        "labels": issue.labels.iter().map(|label| LABELS[*label].0).collect::<Vec<_>>(),
    })
}

fn find<'a>(state: &'a State, id: &str) -> Result<&'a Issue, Fail> {
    let found = state.issues.iter().find(|issue| issue.id == id);
    found.ok_or_else(|| Fail::not_found(id))
}

fn place(state: &State, id: &str) -> Result<usize, Fail> {
    let found = state.issues.iter().position(|issue| issue.id == id);
    found.ok_or_else(|| Fail::not_found(id))
}

/// Whether an issue passes the filter of a call. A field that is left out lets all pass.
fn kept(issue: &Issue, team: Option<usize>, filter: &Value) -> bool {
    let text = |name: &str| filter[name].as_str().filter(|text| !text.is_empty());
    let number = |name: &str| filter[name].as_i64();
    team.is_none_or(|team| issue.team == team)
        && text("assignee").is_none_or(|wanted| match issue.assignee {
            Some(person) => PEOPLE[person].0 == wanted,
            None => wanted == "none",
        })
        && text("label").is_none_or(|wanted| issue.labels.iter().any(|at| LABELS[*at].0 == wanted))
        && number("priority").is_none_or(|wanted| issue.priority as i64 == wanted)
        && number("cycle").is_none_or(|wanted| issue.cycle == Some(wanted))
        && text("text").is_none_or(|wanted| holds(issue, wanted))
}

/// Whether every word of `text` stands in the title or the id of an issue.
fn holds(issue: &Issue, text: &str) -> bool {
    let all = format!("{} {}", issue.id, issue.title).to_lowercase();
    text.to_lowercase()
        .split_whitespace()
        .all(|word| all.contains(word))
}

fn viewer(state: &mut State, call: &mut Call<'_>) -> Answer {
    let me = (!call.user.is_null() && !state.deleted).then(|| account(state));
    Ok(json!({ "viewer": me }))
}

fn account(state: &State) -> Value {
    let mut me = person(DEMO.2);
    me["email"] = json!(DEMO.0);
    me["role"] = json!(PEOPLE[DEMO.2].3);
    me["unread"] = json!(state.read.iter().filter(|read| !**read).count());
    me
}

fn workspace(state: &mut State, _: &mut Call<'_>) -> Answer {
    if state.deleted {
        return Err(Fail::new(410, "workspace_deleted"));
    }
    let list = |rows: &[(&str, &str)]| {
        rows.iter()
            .map(|(id, name)| json!({ "id": id, "name": name }))
            .collect::<Vec<_>>()
    };
    let labels = LABELS.map(|(id, name, color)| json!({ "id": id, "name": name, "color": color }));
    let teams = TEAMS.map(|(id, name, ..)| (id, name));
    Ok(json!({ "workspace": {
        "id": WORKSPACE.0,
        "name": WORKSPACE.1,
        "now": NOW,
        "cycle": CYCLE,
        "features": ["cycles", "insights"],
        "teams": list(&teams),
        "states": list(&STATES),
        "labels": labels,
        "members": (0..PEOPLE.len()).map(person).collect::<Vec<_>>(),
    } }))
}

fn board(state: &mut State, call: &mut Call<'_>) -> Answer {
    let team = team_at(call.text("team"))?;
    let columns = COLUMNS.map(|id| {
        let cards = state
            .issues
            .iter()
            .filter(|issue| STATES[issue.state].0 == id)
            .filter(|issue| kept(issue, Some(team), &call.fields["filter"]));
        json!({ "state": id, "issues": cards.map(card).collect::<Vec<_>>() })
    });
    Ok(json!({ "board": { "team": TEAMS[team].0, "columns": columns } }))
}

/// The issues a filter keeps in the order of a list.
fn listed<'a>(state: &'a State, call: &Call<'_>) -> Result<Vec<&'a Issue>, Fail> {
    let team = call.fields["team"].as_str().map(team_at).transpose()?;
    let kept = |issue: &&Issue| kept(issue, team, &call.fields["filter"]);
    let mut rows: Vec<&Issue> = state.issues.iter().filter(kept).collect();
    rows.sort_by_key(|issue| issue.state);
    Ok(rows)
}

fn issue_list(state: &mut State, call: &mut Call<'_>) -> Answer {
    let rows = listed(state, call)?;
    let start = match call.fields["after"].as_str() {
        Some(cursor) => offset(cursor).ok_or_else(|| refuse("bad_cursor"))?,
        None => 0,
    };
    let size = usize::try_from(call.number("first")).map_or(1, |first| first.clamp(1, 50));
    let end = (start + size).min(rows.len());
    let nodes: Vec<Value> = rows
        .iter()
        .skip(start)
        .take(size)
        .copied()
        .map(card)
        .collect();
    let groups = STATES.iter().enumerate().map(|(at, (id, _))| {
        json!({ "state": id, "count": rows.iter().filter(|issue| issue.state == at).count() })
    });
    let more = end < rows.len();
    Ok(json!({ "issues": {
        "totalCount": rows.len(),
        "groups": groups.collect::<Vec<_>>(),
        "nodes": nodes,
        "pageInfo": { "hasNextPage": more, "endCursor": more.then(|| cursor(end)) },
    } }))
}

/// A cursor is a place in the list under base64 so that a client reads nothing in it.
fn cursor(at: usize) -> String {
    URL_SAFE_NO_PAD.encode(format!("issue:{at}"))
}

fn offset(cursor: &str) -> Option<usize> {
    let text = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor).ok()?).ok()?;
    text.strip_prefix("issue:")?.parse().ok()
}

fn issue(state: &mut State, call: &mut Call<'_>) -> Answer {
    let issue = find(state, call.text("id"))?;
    let mut whole = card(issue);
    whole["description"] = json!(issue.description);
    whole["createdAt"] = json!(issue.created);
    whole["creator"] = person(issue.creator);
    whole["comments"] = json!(issue.comments);
    whole["activity"] = json!(issue.activity);
    Ok(json!({ "issue": whole }))
}

/// What a team did in one week: the issues it wrote and the ones it finished. `back`
/// counts the weeks from this one.
fn week(team: usize, back: i64) -> (i64, i64) {
    // This week is only two days old.
    let share = if back == 0 { 0.35 } else { 1.0 };
    let of = |shift: u64, base: f64| {
        let wave = noise(100 * (team as u64 + 1) + back as u64 * 3 + shift);
        ((base + wave * 6.0) * share).round() as i64
    };
    (of(1, 4.0), of(2, if back < 8 { 5.0 } else { 3.0 }))
}

fn cycles(state: &mut State, call: &mut Call<'_>) -> Answer {
    let team = team_at(call.text("team"))?;
    let count = |cycle: i64, states: &[&str]| {
        let mine = state.issues.iter().filter(|issue| {
            issue.team == team
                && issue.cycle == Some(cycle)
                && STATES[issue.state].0 != "canceled"
                && (states.is_empty() || states.contains(&STATES[issue.state].0))
        });
        mine.count()
    };
    let rows = (CYCLE - 5..=CYCLE + 1).rev().map(|number| {
        let start = CYCLE_START + (number - CYCLE) * 14 * DAY;
        let seed = number as u64 * 17 + team as u64;
        // Issues of the older cycles are in the archive and only their count is left.
        let (scope, started, done) = match number >= CYCLE {
            true => (
                count(number, &[]),
                count(number, &["progress", "review"]),
                count(number, &["done"]),
            ),
            false => {
                // The two weeks of the cycle. This cycle began one week back.
                let last = (CYCLE - number) * 2;
                let done = (week(team, last).1 + week(team, last + 1).1) as usize;
                let done = done - pick(seed + 1, 3);
                (done + pick(seed, 5), 0, done)
            }
        };
        json!({
            "number": number, "startsAt": start, "endsAt": start + 14 * DAY,
            "scope": scope, "started": started, "completed": done,
        })
    });
    let rows: Vec<Value> = rows.collect();
    let today = (NOW - CYCLE_START) / DAY;
    let (scope, done) = (rows[1]["scope"].as_i64(), rows[1]["completed"].as_i64());
    let (scope, done) = (scope.unwrap_or(0), done.unwrap_or(0));
    let progress = (0..=today).map(|day| {
        // Two issues joined on the third day and one more on the sixth.
        let late = i64::from(day < 3) * 2 + i64::from(day < 6);
        json!({ "day": day, "scope": (scope - late).max(0), "completed": done * day * (day + 2) / (today * (today + 2)) })
    });
    Ok(
        json!({ "cycles": { "current": CYCLE, "nodes": rows, "progress": progress.collect::<Vec<_>>() } }),
    )
}

fn insights(state: &mut State, call: &mut Call<'_>) -> Answer {
    let team = call.fields["team"].as_str().map(team_at).transpose()?;
    let weeks = call.number("weeks").clamp(4, 26);
    let seed = team.map_or(900, |team| 100 * (team as u64 + 1));
    let rows: Vec<(i64, i64, i64)> = (0..weeks)
        .rev()
        .map(|back| {
            // Monday of the week.
            let start = CYCLE_START + 7 * DAY - back * 7 * DAY;
            (0..TEAMS.len())
                .filter(|one| team.is_none_or(|team| team == *one))
                .map(|one| week(one, back))
                .fold((start, 0, 0), |sum, (created, done)| {
                    (start, sum.1 + created, sum.2 + done)
                })
        })
        .collect();
    let open: Vec<&Issue> = state
        .issues
        .iter()
        .filter(|issue| kept(issue, team, &Value::Null))
        .filter(|issue| !matches!(STATES[issue.state].0, "done" | "canceled"))
        .collect();
    let mut people: Vec<(Value, usize)> = (0..PEOPLE.len())
        .map(Some)
        .chain([None])
        .map(|who| {
            let count = open.iter().filter(|issue| issue.assignee == who).count();
            (json!(who.map(person)), count)
        })
        .filter(|(_, count)| *count > 0)
        .collect();
    people.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    let mut labels = LABELS
        .iter()
        .enumerate()
        .map(|(at, label)| {
            let count = open
                .iter()
                .filter(|issue| issue.labels.contains(&at))
                .count();
            (label.0, count)
        })
        .collect::<Vec<_>>();
    labels.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    Ok(json!({ "insights": {
        "open": open.len(),
        "urgent": open.iter().filter(|issue| issue.priority == 1).count(),
        "created": rows.iter().map(|row| row.1).sum::<i64>(),
        "completed": rows.iter().map(|row| row.2).sum::<i64>(),
        "medianDays": (24.0 + noise(seed + weeks as u64) * 28.0).round() / 10.0,
        "weeks": rows.iter().map(|(start, created, completed)| json!({ "start": start, "created": created, "completed": completed })).collect::<Vec<_>>(),
        "people": people.iter().map(|(person, open)| json!({ "person": person, "open": open })).collect::<Vec<_>>(),
        "labels": labels.iter().map(|(label, open)| json!({ "label": label, "open": open })).collect::<Vec<_>>(),
    } }))
}

fn search(state: &mut State, call: &mut Call<'_>) -> Answer {
    let first = usize::try_from(call.number("first")).map_or(1, |first| first.clamp(1, 20));
    let found = state
        .issues
        .iter()
        .filter(|issue| holds(issue, call.text("text")));
    Ok(json!({ "searchIssues": found.take(first).map(card).collect::<Vec<_>>() }))
}

fn inbox(state: &mut State, _: &mut Call<'_>) -> Answer {
    let mut rows = Vec::new();
    for (n, (id, who, kind, hours, _, text)) in INBOX.iter().enumerate() {
        // An issue that went away takes its messages with it.
        let Ok(issue) = find(state, id) else { continue };
        rows.push(json!({
            "id": format!("ntf_{}", 60 - n), "kind": kind, "text": text,
            "at": sent(*hours), "read": state.read[n],
            "actor": person(*who), "issue": card(issue),
        }));
    }
    Ok(json!({ "inbox": rows }))
}

fn mark_read(state: &mut State, call: &mut Call<'_>) -> Answer {
    let ids = call.fields["ids"].as_array().into_iter().flatten();
    let rows = ids.map(|id| {
        let at = (0..INBOX.len()).find(|n| *id == format!("ntf_{}", 60 - n));
        at.ok_or_else(|| refuse("unknown_message"))
    });
    for at in rows.collect::<Result<Vec<_>, _>>()? {
        state.read[at] = true;
    }
    Ok(json!({ "markRead": { "unread": state.read.iter().filter(|read| !**read).count() } }))
}

fn settings(state: &mut State, _: &mut Call<'_>) -> Answer {
    let members = PEOPLE
        .iter()
        .enumerate()
        .map(|(at, (id, _, _, role, hours))| {
            let mut row = person(at);
            row["email"] = json!(if at == DEMO.2 {
                DEMO.0.to_owned()
            } else {
                format!("{id}@larkfield.test")
            });
            row["role"] = json!(role);
            row["seenAt"] = json!(NOW - hours * HOUR);
            row
        });
    Ok(
        json!({ "settings": { "notifications": state.settings, "members": members.collect::<Vec<_>>() } }),
    )
}

fn update_settings(state: &mut State, call: &mut Call<'_>) -> Answer {
    let input = &call.fields["input"];
    for name in ["assigned", "commented", "moved"] {
        if let Some(on) = input[name].as_bool() {
            state.settings[name] = json!(on);
        }
    }
    match input["digest"].as_str() {
        Some(digest @ ("off" | "daily" | "weekly")) => state.settings["digest"] = json!(digest),
        Some(_) => return Err(refuse("unknown_digest")),
        None => {}
    }
    Ok(json!({ "updateSettings": { "notifications": state.settings } }))
}

fn sign_in(state: &mut State, call: &mut Call<'_>) -> Answer {
    if (call.text("email"), call.text("password")) != (DEMO.0, DEMO.1) {
        return Err(Fail::new(401, "bad_credentials"));
    }
    call.set_cookie(COOKIE, SESSION, true);
    Ok(json!({ "signIn": { "viewer": account(state) } }))
}

/// Takes the session cookie away from the browser.
fn forget(call: &mut Call<'_>) {
    let gone = format!("{COOKIE}=; Path=/; Max-Age=0; SameSite=Lax; HttpOnly");
    call.set_header("set-cookie", &gone);
}

fn sign_out(_: &mut State, call: &mut Call<'_>) -> Answer {
    forget(call);
    Ok(json!({ "signOut": { "ok": true } }))
}

/// Writes the fields of an input into an issue. Each change leaves a line in its activity.
fn change(issue: &mut Issue, input: &Value, who: usize) -> Result<(), Fail> {
    let mut log: Vec<(&str, String)> = Vec::new();
    if let Some(id) = input["state"].as_str() {
        let next = state_at(id)?;
        if next != issue.state {
            log.push(("state", STATES[next].1.to_owned()));
        }
        issue.state = next;
    }
    if let Some(value) = input.get("assignee") {
        issue.assignee = value.as_str().map(person_at).transpose()?;
        let name = issue.assignee.map_or("", |person| PEOPLE[person].1);
        log.push(("assignee", name.to_owned()));
    }
    if let Some(value) = input["priority"].as_i64() {
        let next = usize::try_from(value)
            .ok()
            .filter(|next| *next < PRIORITIES.len());
        issue.priority = next.ok_or_else(|| refuse("unknown_priority"))?;
        log.push(("priority", PRIORITIES[issue.priority].to_owned()));
    }
    if let Some(ids) = input["labels"].as_array() {
        let labels = ids.iter().map(|id| label_at(id.as_str().unwrap_or("")));
        issue.labels = labels.collect::<Result<_, _>>()?;
        log.push(("labels", String::new()));
    }
    if let Some(value) = input.get("estimate") {
        issue.estimate = value.as_i64();
        log.push((
            "estimate",
            issue
                .estimate
                .map_or(String::new(), |points| points.to_string()),
        ));
    }
    if let Some(value) = input.get("cycle") {
        issue.cycle = value.as_i64();
        log.push((
            "cycle",
            issue.cycle.map_or(String::new(), |cycle| cycle.to_string()),
        ));
    }
    if let Some(title) = input["title"].as_str() {
        if title.trim().is_empty() {
            return Err(refuse("empty_title"));
        }
        issue.title = title.trim().to_owned();
        log.push(("title", String::new()));
    }
    if let Some(text) = input["description"].as_str() {
        issue.description = text.trim().to_owned();
        log.push(("description", String::new()));
    }
    for (kind, to) in log {
        let id = format!("act_{}_{}", issue.id, issue.activity.len());
        issue.activity.push(entry(&id, kind, &to, who, NOW));
    }
    issue.updated = NOW;
    Ok(())
}

/// Changes an issue and gives it its new place on the board: above the card `before`,
/// under the card `after` or on top of its new column.
fn alter(state: &mut State, id: &str, input: &Value, who: usize) -> Answer {
    let at = place(state, id)?;
    let mut issue = state.issues[at].clone();
    change(&mut issue, input, who)?;
    let answer = card(&issue);
    let moved = issue.state != state.issues[at].state;
    let next = |state: &State, name: &str| {
        let near = input[name].as_str().filter(|near| *near != id)?;
        place(state, near).ok()
    };
    if moved || !input["before"].is_null() || !input["after"].is_null() {
        state.issues.remove(at);
        let to = next(state, "before")
            .or_else(|| next(state, "after").map(|at| at + 1))
            .unwrap_or(0);
        state.issues.insert(to, issue);
    } else {
        state.issues[at] = issue;
    }
    Ok(answer)
}

fn update_issue(state: &mut State, call: &mut Call<'_>) -> Answer {
    let issue = alter(state, call.text("id"), &call.fields["input"], DEMO.2)?;
    Ok(json!({ "updateIssue": { "issue": issue } }))
}

fn create_issue(state: &mut State, call: &mut Call<'_>) -> Answer {
    let input = &call.fields["input"];
    let team = team_at(input["team"].as_str().unwrap_or(""))?;
    if input["title"]
        .as_str()
        .is_none_or(|title| title.trim().is_empty())
    {
        return Err(refuse("empty_title"));
    }
    let id = format!("{}-{}", TEAMS[team].0, state.next[team]);
    let mut issue = Issue {
        id: id.clone(),
        team,
        title: String::new(),
        description: String::new(),
        state: state_at("backlog")?,
        priority: 0,
        assignee: None,
        creator: DEMO.2,
        labels: Vec::new(),
        estimate: None,
        cycle: None,
        created: NOW,
        updated: NOW,
        comments: Vec::new(),
        activity: Vec::new(),
    };
    change(&mut issue, input, DEMO.2)?;
    issue.activity = vec![entry(&format!("act_{id}_0"), "created", "", DEMO.2, NOW)];
    let answer = card(&issue);
    state.next[team] += 1;
    state.issues.insert(0, issue);
    Ok(json!({ "createIssue": { "issue": answer } }))
}

fn say(state: &mut State, id: &str, text: &str, who: usize) -> Answer {
    let at = place(state, id)?;
    state.comments += 1;
    let comment = remark(&format!("com_{}", state.comments), text, who, NOW);
    state.issues[at].comments.push(comment.clone());
    state.issues[at].updated = NOW;
    Ok(comment)
}

fn add_comment(state: &mut State, call: &mut Call<'_>) -> Answer {
    let text = call.text("body").trim();
    if text.is_empty() {
        return Err(refuse("empty_comment"));
    }
    let comment = say(state, call.text("issue"), text, DEMO.2)?;
    Ok(json!({ "addComment": { "comment": comment } }))
}

fn delete_workspace(state: &mut State, call: &mut Call<'_>) -> Answer {
    if call.text("name") != WORKSPACE.1 {
        return Err(refuse("wrong_name"));
    }
    state.issues.clear();
    state.deleted = true;
    forget(call);
    Ok(json!({ "deleteWorkspace": { "ok": true } }))
}

fn export_issues(state: &mut State, call: &mut Call<'_>) -> Answer {
    let rows = listed(state, call)?;
    let mut text = "id,title,state,priority,assignee\n".to_owned();
    for issue in &rows {
        let who = issue.assignee.map_or("", |person| PEOPLE[person].1);
        text += &format!(
            "{},\"{}\",{},{},{who}\n",
            issue.id,
            issue.title.replace('"', "\"\""),
            STATES[issue.state].1,
            PRIORITIES[issue.priority]
        );
    }
    Ok(json!({ "exportIssues": { "filename": "issues.csv", "rows": rows.len(), "content": text } }))
}

fn merge_issues(state: &mut State, call: &mut Call<'_>) -> Answer {
    let into = call.text("into");
    find(state, into)?;
    let ids = call.fields["ids"].as_array().cloned().unwrap_or_default();
    for id in ids
        .iter()
        .filter_map(Value::as_str)
        .filter(|id| *id != into)
    {
        alter(state, id, &json!({ "state": "canceled" }), DEMO.2)?;
        say(state, id, &format!("Merged into {into}."), DEMO.2)?;
    }
    Ok(json!({ "mergeIssues": { "issue": card(find(state, into)?) } }))
}

fn webhooks(_: &mut State, _: &mut Call<'_>) -> Answer {
    Ok(json!({ "webhooks": [
        { "id": "whk_3", "url": "https://build.larkfield.test/issues", "events": ["issue.updated"], "active": true },
        { "id": "whk_2", "url": "https://desk.larkfield.test/hook", "events": ["issue.created", "comment.created"], "active": false },
    ] }))
}

/// What happens in the workspace while the page is open. A stream sends the next three
/// changes and stays open. The page comes back a minute after it ended and a browser that
/// lost the connection after half a minute.
fn workspace_events(state: &mut State, call: &mut Call<'_>) -> Answer {
    if call.text("workspace") != WORKSPACE.0 || state.deleted {
        return Err(Fail::not_found(call.text("workspace")));
    }
    let mut events = vec![json!([0, "retry: 30000\n\n"])];
    for pause in [3_500, 6_000, 8_000] {
        let Some((id, who, kind, value)) = LIVE.get(state.live) else {
            break;
        };
        state.live += 1;
        let comment = match *kind {
            "comment" => Some(say(state, id, value, *who)?),
            field => {
                let mut input = json!({});
                input[field] = json!(value);
                alter(state, id, &input, *who)?;
                None
            }
        };
        let event = json!({ "data": { "workspaceEvents": {
            "id": format!("evt_{}", state.live),
            "kind": kind,
            "at": NOW,
            "actor": person(*who),
            "issue": card(find(state, id)?),
            "comment": comment,
        } } });
        events.push(json!([pause, format!("event: next\ndata: {event}\n\n")]));
    }
    events.extend(std::iter::repeat_n(json!([15_000, ":\n\n"]), BEATS));
    events.push(json!([0, "event: complete\ndata: {}\n\n"]));
    Ok(json!(events))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        http::Response,
        site::testkit::{self, body},
        truth,
    };

    fn operation(name: &str, variables: Value) -> Value {
        json!({ "operationName": name, "query": format!("query {name}"), "variables": variables })
    }

    fn post(state: &Mutex<State>, signed: bool, call: &Value) -> Response {
        let headers = match signed {
            true => Tracker::credentials(DEMO.0, "user", ("POST", "/graphql", "")),
            false => String::new(),
        };
        testkit::call::<Tracker>(state, "POST", "/graphql", None, &headers, &call.to_string())
    }

    fn data(state: &Mutex<State>, name: &str, variables: Value) -> Value {
        body(&post(state, true, &operation(name, variables)))["data"].take()
    }

    /// The ids of a column of the platform board from top to bottom.
    fn column(state: &Mutex<State>, name: &str) -> Vec<String> {
        let board = data(state, "Board", json!({ "team": "PLT" }));
        let columns = board["board"]["columns"].as_array().expect("columns");
        let cards = columns.iter().find(|column| column["state"] == name);
        let cards = cards.and_then(|column| column["issues"].as_array());
        cards
            .expect("a column")
            .iter()
            .filter_map(|card| card["id"].as_str().map(str::to_owned))
            .collect()
    }

    #[test]
    fn the_key_agrees_with_the_copy() {
        truth::check::<Tracker>(Tracker::KEY).unwrap_or_else(|problems| panic!("{problems:#?}"));
    }

    #[test]
    fn a_batch_is_answered_in_its_order_and_one_bad_call_spoils_no_other() {
        let state = Mutex::new(State::default());
        let calls = json!([
            operation("Viewer", json!({})),
            operation("Board", json!({ "team": "XYZ" })),
            operation("Workspace", json!({})),
        ]);
        let answer = post(&state, false, &calls);
        assert_eq!(answer.status, 200);
        let answer = body(&answer);
        assert_eq!(answer[0]["data"]["viewer"], Value::Null);
        assert_eq!(answer[1]["errors"][0]["extensions"]["code"], "NOT_FOUND");
        assert_eq!(answer[2]["data"]["workspace"]["name"], WORKSPACE.1);
    }

    #[test]
    fn a_write_needs_the_session_that_the_sign_in_hands_out() {
        let state = Mutex::new(State::default());
        let write = operation(
            "UpdateIssue",
            json!({ "id": "PLT-240", "input": { "state": "done" } }),
        );
        let refused = post(&state, false, &write);
        let code = body(&refused)["errors"][0]["extensions"]["code"].take();
        assert_eq!((refused.status, code), (200, json!("UNAUTHENTICATED")));
        assert!(!column(&state, "done").contains(&"PLT-240".to_owned()));
        let wrong = json!({ "email": DEMO.0, "password": "demo" });
        let wrong = post(&state, false, &operation("SignIn", wrong));
        assert!(wrong.headers.is_empty());
        let right = json!({ "email": DEMO.0, "password": DEMO.1 });
        let right = post(&state, false, &operation("SignIn", right));
        let (name, cookie) = &right.headers[0];
        assert_eq!(*name, "set-cookie");
        assert!(
            cookie.contains(SESSION) && cookie.contains("HttpOnly"),
            "{cookie}"
        );
        assert_eq!(body(&post(&state, true, &write))["errors"], Value::Null);
        assert_eq!(column(&state, "done")[0], "PLT-240");
    }

    #[test]
    fn an_issue_lands_where_it_was_dropped() {
        let state = Mutex::new(State::default());
        let progress = column(&state, "progress");
        let drop = |input: Value| {
            data(
                &state,
                "UpdateIssue",
                json!({ "id": "PLT-240", "input": input }),
            )
        };
        drop(json!({ "state": "progress", "before": progress[1] }));
        assert_eq!(column(&state, "progress")[1], "PLT-240");
        drop(json!({ "state": "progress", "after": progress[progress.len() - 1] }));
        assert_eq!(
            column(&state, "progress").last().map(String::as_str),
            Some("PLT-240")
        );
        let unknown = drop(json!({ "state": "nowhere" }));
        assert_eq!(unknown, Value::Null);
    }

    #[test]
    fn the_cursor_brings_every_issue_once() {
        let state = Mutex::new(State::default());
        let (mut seen, mut after) = (BTreeSet::new(), Value::Null);
        loop {
            let page = data(&state, "IssueList", json!({ "first": 40, "after": after }));
            let page = &page["issues"];
            for row in page["nodes"].as_array().expect("rows") {
                assert!(seen.insert(row["id"].as_str().expect("an id").to_owned()));
            }
            after = page["pageInfo"]["endCursor"].clone();
            if after.is_null() {
                assert_eq!(page["totalCount"], seen.len());
                break;
            }
        }
    }

    #[test]
    fn the_insights_go_by_the_hash_of_their_query() {
        let text = include_str!(
            "../../../test-fixtures/api-scan-sites/tracker/src/queries/insights.graphql"
        );
        let hash: String = Sha256::digest(text.trim().as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(hash, INSIGHTS);
        let state = Mutex::new(State::default());
        let mut call = operation("Insights", json!({ "weeks": 12 }));
        let named = post(&state, false, &call);
        let code = &body(&named)["errors"][0]["extensions"]["code"];
        assert_eq!(code, "PERSISTED_QUERY_NOT_FOUND");
        call["extensions"] = json!({ "persistedQuery": { "version": 1, "sha256Hash": hash } });
        let weeks = body(&post(&state, false, &call))["data"]["insights"]["weeks"].take();
        assert_eq!(weeks.as_array().map(Vec::len), Some(12));
    }

    #[test]
    fn what_the_inbox_tells_stands_on_its_issue() {
        let state = Mutex::new(State::default());
        let inbox = data(&state, "Inbox", json!({}));
        for row in inbox["inbox"].as_array().expect("messages") {
            let issue = data(&state, "Issue", json!({ "id": row["issue"]["id"] }))["issue"].take();
            let (rows, time) = match row["kind"].as_str() {
                Some("commented" | "mentioned") => (&issue["comments"], "createdAt"),
                _ => (&issue["activity"], "at"),
            };
            let told = rows.as_array().expect("rows").iter().any(|one| {
                one[time] == row["at"]
                    && [&one["actor"], &one["author"]].contains(&&row["actor"])
                    && (one["body"].is_null() || one["body"] == row["text"])
            });
            assert!(told, "{row}");
            assert!(issue["createdAt"].as_i64() < row["at"].as_i64(), "{row}");
        }
    }

    #[test]
    fn the_teams_add_up_to_the_insights_of_all() {
        let state = Mutex::new(State::default());
        let sums = |team: Value| {
            let call = json!({
                "operationName": "Insights",
                "variables": { "team": team, "weeks": 12 },
                "extensions": { "persistedQuery": { "version": 1, "sha256Hash": INSIGHTS } },
            });
            let found = body(&post(&state, false, &call))["data"]["insights"].take();
            ["open", "created", "completed"].map(|name| found[name].as_i64().expect("a number"))
        };
        let teams = TEAMS.map(|team| sums(json!(team.0)));
        let whole = [0, 1, 2].map(|at| teams.iter().map(|team| team[at]).sum::<i64>());
        assert_eq!(whole, sums(Value::Null));
    }

    #[test]
    fn a_stream_sends_the_changes_of_others_and_the_next_one_goes_on_from_there() {
        let state = Mutex::new(State::default());
        let variables = format!("%7B%22workspace%22:%22{}%22%7D", WORKSPACE.0);
        let target = format!(
            "/graphql?operationName=WorkspaceEvents&query=WorkspaceEvents&variables={variables}"
        );
        let open = || testkit::call::<Tracker>(&state, "GET", &target, None, "", "").events;
        assert!(column(&state, "review").contains(&"PLT-246".to_owned()));
        let first = open();
        assert!(first[0].1.starts_with("retry:"));
        assert!(first[1].1.contains("PLT-246"), "{}", first[1].1);
        assert_eq!(column(&state, "done")[0], "PLT-246");
        assert!(!open()[1].1.contains("PLT-246"));
        (0..LIVE.len()).for_each(|_| drop(open()));
        assert_eq!(open().len(), BEATS + 2);
    }
}
