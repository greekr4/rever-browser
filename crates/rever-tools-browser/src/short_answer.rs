//! Short answers for an agent outside of Rever that works in a tab of its own.
//!
//! Every action answers with an outline of the page, and most of it says what the last one
//! said. So the app keeps the outline it gave last for each tab, and an action is answered
//! with the lines that changed. Refs keep their number for that long
//! ([`SnapshotOptions::kept`](rever_snapshot::snapshot::SnapshotOptions::kept)), and the
//! answer says that it is a part.
//!
//! The whole outline comes at the first look, on another page or address, when most of it
//! changed, when the agent asks, and when the agent may not have the last one any more:
//! somebody else read the page or acted in it, [`REMEMBERED`] went by, or [`PARTS`] short
//! answers came since. A program that clears old answers out of the context of an agent goes
//! by their number, and one that sleeps by the time.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rever_tools_api::caller::{self, AgentId};
use rever_tools_api::tool::ToolContext;

use crate::{Tab, lock};

/// How long an agent is taken to know its last answer.
const REMEMBERED: Duration = Duration::from_secs(300);

/// Short answers in a row, then the whole outline comes again.
const PARTS: usize = 10;

/// Bytes of the longest outline that is kept. A longer one is always given whole: the shell
/// tool of an agent cuts an answer at about 30,000 characters, and then it never saw the end.
const LONGEST: usize = 25_000;

/// Lines to compare, those of the one outline times those of the other. Above it the whole
/// outline comes.
const MOST_COMPARED: usize = 1_000_000;

/// Heads a short answer.
pub(crate) const PART: &str = "--- part of the snapshot: only the lines that changed since your last answer from this tab (+ new or changed, - gone or out of view, = unchanged, to show where). All other lines are as they were and their refs still work. browser_snapshot gives all that is in view ---";

/// The part when no line changed. An outline does not hold all that an action can change.
pub(crate) const NOTHING: &str = "No line of the snapshot changed so far. That does not say that the action failed: a pressed state, the end of a long text and what is out of view are not in it.";

/// What an agent is shown of a tab.
pub(crate) struct Look {
    pub agent: AgentId,
    /// A moment before the page was read.
    pub at: Instant,
    /// [`SnapshotResult::document`](rever_snapshot::snapshot::SnapshotResult::document).
    pub document: u64,
    /// The address as the agent sees it.
    pub url: String,
    pub outline: String,
    /// Short answers since the last whole outline.
    pub parts: usize,
}

/// The last looks, by [`Tab::number`].
#[derive(Default)]
struct Looks(Mutex<HashMap<usize, Look>>);

impl Looks {
    /// Keep `now` as what the agent has of `tab`. What changed since its look before, or
    /// `None` when that one does not count any more or the agent gets the `whole` outline.
    fn next(
        &self,
        tab: usize,
        mut now: Look,
        user_did: Option<Instant>,
        whole: bool,
    ) -> Option<String> {
        let mut looks = lock(&self.0);
        let last = looks.remove(&tab).filter(|last| {
            !whole
                && (last.agent == now.agent && last.document == now.document)
                && last.url == now.url
                && user_did.is_none_or(|did| did < last.at)
                && now.at.saturating_duration_since(last.at) < REMEMBERED
                && last.parts < PARTS
        });
        let part = last.and_then(|last| {
            let part = changes(&last.outline, &now.outline)?;
            // Little is saved then, and the whole is easier to read.
            let short = (PART.len() + part.len()) * 3 <= now.outline.len() * 2;
            short.then(|| (last.parts + 1, part))
        });
        let (parts, part) = part.unzip();
        now.parts = parts.unwrap_or_default();
        // shortcut: the refs in a frame of another site are counted anew in each snapshot, so
        // a page with one is always given whole. Number them as those of the page if that
        // costs too much.
        if now.outline.len() <= LONGEST && !now.outline.contains("[ref=f") {
            looks.insert(tab, now);
        }
        part
    }
}

/// The agent that gets short answers from `tab`: one outside the app that says who it is and
/// names the tab.
pub(crate) fn reader(tab: Option<&Tab>) -> Option<AgentId> {
    let agent = caller::agent().filter(|agent| agent.as_str() != AgentId::LEGACY)?;
    tab.is_some().then_some(agent)
}

/// What changed in `tab`, the agent's own, since its last look, or `None` for the whole
/// outline, which it gets of `whole` or of any other tab.
pub(crate) async fn part(
    ctx: &ToolContext,
    tab: &Tab,
    mut now: Look,
    whole: bool,
) -> Option<String> {
    let looks = ctx.state::<Looks>();
    let tabs = ctx.browser.tabs().await.unwrap_or_default();
    let info = tab.key.place_in(&tabs).map(|index| &tabs[index]);
    let Some(info) = info.filter(|info| info.mine()) else {
        lock(&looks.0).remove(&tab.number);
        return None;
    };
    now.outline = now.outline.replace(" *new [ref=", " [ref=");
    looks.next(tab.number, now, info.user_did, whole)
}

/// The agent does not have the outline of `tab` any more, or the tab closed.
pub(crate) fn forget(ctx: &ToolContext, tab: usize) {
    lock(&ctx.state::<Looks>().0).remove(&tab);
}

/// The ref of a line, with its brackets.
fn ref_in(line: &str) -> Option<&str> {
    // Behind the last quote: what stands in quotes is the text of the page.
    let line = line.rsplit('"').next()?;
    let line = &line[line.find("[ref=")?..];
    line.split_inclusive(']').next()
}

/// The lines of `new` that `old` does not have in that place, marked `+`, and those only
/// `old` has, marked `-`. `None` when there is too much to compare.
fn changes(old: &str, new: &str) -> Option<String> {
    let old: Vec<&str> = old.lines().collect();
    let new: Vec<&str> = new.lines().collect();
    let (before, after): (Vec<_>, Vec<_>) = (
        old.iter().map(masked).collect(),
        new.iter().map(masked).collect(),
    );
    let same = |(a, b): &(&Cow<str>, &Cow<str>)| a == b;
    let head = before.iter().zip(&after).take_while(same).count();
    let (rest, more) = (before[head..].iter().rev(), after[head..].iter().rev());
    let tail = rest.zip(more).take_while(same).count();
    let (before, after) = (
        &before[head..before.len() - tail],
        &after[head..after.len() - tail],
    );
    let width = after.len() + 1;
    if before.len() * after.len() > MOST_COMPARED {
        return None;
    }
    // The longest run of lines both have, from each place on.
    let mut both = vec![0_u32; (before.len() + 1) * width];
    for i in (0..before.len()).rev() {
        for j in (0..after.len()).rev() {
            both[i * width + j] = if before[i] == after[j] {
                both[(i + 1) * width + j + 1] + 1
            } else {
                both[(i + 1) * width + j].max(both[i * width + j + 1])
            };
        }
    }
    let kept_refs: HashSet<&str> = new.iter().filter_map(|line| ref_in(line)).collect();
    let mut told = Told {
        lines: Vec::new(),
        near: new[..head]
            .iter()
            .rfind(|line| ref_in(line).is_some())
            .copied(),
    };
    let (mut i, mut j) = (0, 0);
    while i < before.len() || j < after.len() {
        if i < before.len() && j < after.len() && before[i] == after[j] {
            let line = new[head + j];
            if ref_in(line).is_some() {
                told.near = Some(line);
            }
            (i, j) = (i + 1, j + 1);
        } else if j == after.len()
            || (i < before.len() && both[(i + 1) * width + j] >= both[i * width + j + 1])
        {
            let line = old[head + i];
            // What still has its ref stands there as changed, and so does a count.
            let changed = match ref_in(line) {
                Some(r) => kept_refs.contains(r),
                None => {
                    is_count(line) && new.iter().any(|new| but_digits(new).eq(but_digits(line)))
                }
            };
            if !changed {
                told.line('-', line);
            }
            i += 1;
        } else {
            let line = new[head + j];
            told.line('+', line);
            if ref_in(line).is_some() {
                told.near = None;
            }
            j += 1;
        }
    }
    if told.lines.is_empty() {
        return Some(NOTHING.to_owned());
    }
    Some(told.lines.join("\n"))
}

/// The lines of a short answer.
struct Told<'a> {
    lines: Vec<String>,
    /// The nearest line above with a ref, while the answer does not have it.
    near: Option<&'a str>,
}

impl Told<'_> {
    fn line(&mut self, mark: char, line: &str) {
        if let Some(near) = self.near.take() {
            self.lines.push(format!("= {near}"));
        }
        self.lines.push(format!("{mark} {line}"));
    }
}

/// Whether a line is the app's own, with how much of the page the outline leaves out.
fn is_count(line: &str) -> bool {
    line.trim_start_matches([' ', '-']).starts_with('[')
}

fn but_digits(line: &str) -> impl Iterator<Item = char> {
    line.chars().filter(|c| !c.is_ascii_digit())
}

/// A masked value has as many dots as the text has letters. How many is no change, and
/// nobody's to know.
fn masked<'a>(line: &&'a str) -> Cow<'a, str> {
    if !line.contains("••") {
        return Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    for c in line.chars() {
        if c != '•' || !out.ends_with('•') {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rever_tools_api::caller::as_external_agent;
    use rever_tools_api::tool::{TabAgent, TabInfo, TabOwner, Tool};
    use serde_json::{Value, json};

    use super::*;
    use crate::browser::{
        BrowserClick, BrowserHistory, BrowserHover, BrowserPressKey, BrowserSelectOption,
        BrowserSnapshot, BrowserType,
    };
    use crate::insert_text::BrowserInsertText;
    use crate::test_support::{FakeBrowser, call, context};

    fn agent(id: &str) -> AgentId {
        AgentId::from_wire(Some(id))
    }

    const PRODUCTS: [&str; 24] = [
        "Desk lamp",
        "Floor lamp",
        "Oak table",
        "Pine table",
        "Wool rug",
        "Jute rug",
        "Bed frame",
        "Mattress",
        "Pillow",
        "Blanket",
        "Mirror",
        "Clock",
        "Vase",
        "Bowl",
        "Plate",
        "Mug",
        "Fork",
        "Knife",
        "Spoon",
        "Pan",
        "Pot",
        "Kettle",
        "Toaster",
        "Bin",
    ];

    /// A shop with a cart and a button for each product, which has the ref `r<n>`.
    fn shop(cart: &str, products: &[&str]) -> Value {
        let mut nodes = vec![
            json!({ "nodeId": "1", "role": { "value": "RootWebArea" }, "name": { "value": "Shop" }, "childIds": ["c"] }),
            json!({ "nodeId": "c", "role": { "value": "StaticText" }, "name": { "value": cart } }),
        ];
        for (at, name) in products.iter().enumerate() {
            let id = (10 + at).to_string();
            let inside = nodes[0]["childIds"].as_array_mut().unwrap();
            inside.push(json!(id));
            nodes.push(json!({ "nodeId": id, "role": { "value": "button" }, "name": { "value": name }, "backendDOMNodeId": 10 + at }));
        }
        json!({ "meta": { "url": "https://a.test/shop", "title": "Shop" }, "nodes": nodes })
    }

    /// The app with the tab t5, which the agent `one` opened on the shop and looked at.
    struct OneTab {
        page: Arc<FakeBrowser>,
        app: Arc<FakeBrowser>,
        ctx: ToolContext,
    }

    impl OneTab {
        async fn new() -> Self {
            let page = Arc::new(FakeBrowser::new());
            let (app, ctx) = context(FakeBrowser {
                tab_pages: vec![page.clone()],
                ..FakeBrowser::new()
            });
            let mine = TabAgent {
                label: "one".to_owned(),
                gone: false,
                mine: true,
            };
            *app.tabs.lock().unwrap() = vec![TabInfo {
                id: 8,
                number: 5,
                opened_by: TabOwner::Agent,
                agent: Some(mine),
                ..TabInfo::default()
            }];
            let tab = Self { page, app, ctx };
            tab.shows(shop("Cart 0", &PRODUCTS));
            tab.look("one", json!({})).await;
            tab
        }

        fn shows(&self, page: Value) {
            *self.page.capture.lock().unwrap() = Some(page);
        }

        async fn by(&self, who: &str, tool: &dyn Tool, mut args: Value) -> String {
            args["tab"] = json!("t5");
            let answer = as_external_agent(agent(who), call(tool, &self.ctx, args));
            answer.await.unwrap()
        }

        async fn look(&self, who: &str, args: Value) -> String {
            self.by(who, &BrowserSnapshot, args).await
        }

        /// What `one` is answered when it clicks and the page then has `after`.
        async fn click(&self, after: Value, mut args: Value) -> String {
            *self.page.click_leads_to.lock().unwrap() = Some(after);
            args["ref"] = json!("r1");
            self.by("one", &BrowserClick, args).await
        }

        /// The same for a click that puts a product into the cart.
        async fn buy(&self) -> String {
            self.click(shop("Cart 1", &PRODUCTS), json!({})).await
        }
    }

    /// Whether an answer has only what changed. The other kind has all products.
    fn is_part(answer: &str) -> bool {
        let part = answer.contains(PART);
        assert_ne!(part, answer.contains("are now stale"), "{answer}");
        assert_ne!(part, answer.contains("\"Pillow\""), "{answer}");
        part
    }

    #[tokio::test(start_paused = true)]
    async fn an_action_in_its_own_tab_tells_an_agent_what_changed() {
        let answer = OneTab::new().await.buy().await;
        let head = format!("{PART}\nurl: https://a.test/shop\ntitle: Shop\n\n");
        let (_, rest) = answer.split_once(&head).unwrap();
        let (lines, requests) = rest.split_once("\n\n").unwrap();
        assert_eq!(lines, "-   - text \"Cart 0\"\n+   - text \"Cart 1\"");
        assert!(requests.contains("no API requests triggered"), "{requests}");
    }

    /// The tools that use a ref in a tab.
    fn uses() -> [(&'static dyn Tool, Value); 7] {
        [
            (&BrowserClick, json!({})),
            (&BrowserClick, json!({ "how": "right" })),
            (&BrowserHover, json!({})),
            (&BrowserType, json!({ "text": "Ann" })),
            (&BrowserInsertText, json!({ "text": "Ann" })),
            (&BrowserPressKey, json!({ "key": "Enter" })),
            (&BrowserSelectOption, json!({ "values": ["Ann"] })),
        ]
    }

    #[tokio::test(start_paused = true)]
    async fn no_action_in_a_tab_judges_its_ref_twice() {
        for (tool, mut args) in uses() {
            let tab = OneTab::new().await;
            tab.page.calls.lock().unwrap().clear();
            args["ref"] = json!("r1");
            args["tab"] = json!("t5");
            // What the page of the test answers to the action itself is of no matter here.
            let _ = as_external_agent(agent("one"), call(tool, &tab.ctx, args)).await;
            let calls = tab.page.calls.lock().unwrap().clone();
            let looks = calls.iter().filter(|call| call.contains("\"look\""));
            assert_eq!(looks.count(), 1, "{}: {calls:?}", tool.def().name);
        }
    }

    /// Nobody took a snapshot since the page put another lamp into the element of `r1`.
    #[tokio::test(start_paused = true)]
    async fn every_action_in_a_tab_judges_its_ref_first() {
        for (tool, mut args) in uses() {
            let tab = OneTab::new().await;
            let name = &tool.def().name;
            let mut products = PRODUCTS;
            products[0] = "Night lamp";
            tab.shows(shop("Cart 0", &products));
            tab.page.calls.lock().unwrap().clear();
            args["ref"] = json!("r1");
            args["tab"] = json!("t5");
            let answer = as_external_agent(agent("one"), call(tool, &tab.ctx, args)).await;
            let error = answer.unwrap_err();
            assert!(error.contains("ref \"r1\" is gone"), "{name}: {error}");
            let now = "Its element is r25 now: button \"Night lamp\".";
            assert!(error.contains(now), "{name}: {error}");
            // The page was looked at and read, and nothing else.
            let calls = tab.page.calls.lock().unwrap().clone();
            let is_reading = |call: &String| {
                ["\"look\"", "(\"capture\"", "(\"setRefs\""]
                    .iter()
                    .any(|reading| call.contains(reading))
            };
            assert!(calls.iter().all(is_reading), "{name}: {calls:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_whole_outline_comes_when_the_agent_asks_for_it() {
        let tab = OneTab::new().await;
        let changed = shop("Cart 1", &PRODUCTS);
        assert!(!is_part(
            &tab.click(changed, json!({ "whole": true })).await
        ));
        assert!(is_part(&tab.buy().await));
        let look = tab.look("one", json!({})).await;
        assert!(
            !look.contains(PART) && look.contains("\"Pillow\""),
            "{look}"
        );
        assert!(is_part(&tab.buy().await));
        // This one had more in it than an action shows, so it is nothing to compare with.
        tab.look("one", json!({ "belowFold": true })).await;
        assert!(!is_part(&tab.buy().await));
    }

    #[tokio::test(start_paused = true)]
    async fn the_whole_outline_comes_after_the_user_was_in_the_tab() {
        let tab = OneTab::new().await;
        tab.app.tabs.lock().unwrap()[0].user_did = Some(Instant::now());
        assert!(!is_part(&tab.buy().await));
        assert!(is_part(&tab.buy().await));
    }

    #[tokio::test(start_paused = true)]
    async fn the_whole_outline_comes_after_another_agent_read_the_page() {
        let tab = OneTab::new().await;
        let back = json!({ "direction": "back" });
        assert!(is_part(&tab.by("one", &BrowserHistory, back.clone()).await));
        tab.look("two", json!({})).await;
        assert!(!is_part(&tab.by("one", &BrowserHistory, back).await));
    }

    #[tokio::test(start_paused = true)]
    async fn the_whole_outline_comes_on_another_address_and_when_most_of_it_changed() {
        let tab = OneTab::new().await;
        let mut lamps = shop("Cart 1", &PRODUCTS);
        lamps["meta"]["url"] = json!("https://a.test/shop?only=lamps");
        assert!(!is_part(&tab.click(lamps, json!({})).await));
        let tab = OneTab::new().await;
        let others = PRODUCTS.map(|name| if name == "Pillow" { name } else { "Sold out" });
        assert!(!is_part(
            &tab.click(shop("Cart 0", &others), json!({})).await
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_agent_that_opened_the_tab_and_says_who_it_is_gets_a_part() {
        let tab = OneTab::new().await;
        let seen = tab.look(AgentId::LEGACY, json!({})).await;
        let (_, lamp) = seen.split_once("\"Desk lamp\" [ref=").unwrap();
        let click = json!({ "ref": lamp.split(']').next() });
        let answer = tab.by(AgentId::LEGACY, &BrowserClick, click.clone()).await;
        assert!(!is_part(&answer));
        tab.look("one", json!({})).await;
        tab.app.tabs.lock().unwrap()[0].opened_by = TabOwner::User;
        assert!(!is_part(
            &tab.by("one", &BrowserHistory, json!({ "direction": "back" }))
                .await
        ));
        assert!(lock(&tab.ctx.state::<Looks>().0).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_tab_that_closes_gives_its_outline_back() {
        let tab = OneTab::new().await;
        assert_eq!(lock(&tab.ctx.state::<Looks>().0).len(), 1);
        crate::gestures::tab_closed(&tab.ctx, 5);
        assert!(lock(&tab.ctx.state::<Looks>().0).is_empty());
    }

    /// A look of the agent `one` at `at`: `lines` and enough others for a short answer.
    fn look(at: Instant, lines: &str) -> Look {
        let rest: String = (0..40).map(|i| format!("\n- text \"Line {i}\"")).collect();
        Look {
            agent: agent("one"),
            at,
            document: 1,
            url: "https://a.test/".to_owned(),
            outline: format!("{lines}{rest}"),
            parts: 0,
        }
    }

    #[test]
    fn an_outline_counts_for_five_minutes_and_ten_short_answers() {
        let looks = Looks::default();
        let start = Instant::now();
        let after = |secs| look(start + Duration::from_secs(secs), "- text \"One\"");
        let next = |secs| looks.next(5, after(secs), None, false).is_some();
        assert_eq!([next(0), next(299), next(599)], [false, true, false]);
        assert_eq!([(); PARTS].map(|()| next(600)), [true; PARTS]);
        assert_eq!([next(600), next(600)], [false, true]);
    }

    #[test]
    fn an_outline_is_kept_only_when_it_can_be_compared() {
        let looks = Looks::default();
        for lines in ["- button \"Pay\" [ref=f1r1]", &"x".repeat(LONGEST)] {
            looks.next(5, look(Instant::now(), lines), None, false);
            assert!(lock(&looks.0).is_empty());
        }
    }

    #[test]
    fn a_changed_line_is_told_once_below_the_nearest_line_with_a_ref() {
        let old = "- button \"Menu\" [ref=r1]\n- text \"Two\"\n- textbox \"Name\" [ref=r2]\n- link \"Help\" [ref=r3]\n- text \"End\"\n- [3 more below]";
        let new = "- button \"Menu\" [ref=r1]\n- text \"Two\"\n- text \"Three\"\n- textbox \"Name\" value=\"Ann\" [ref=r2]\n- text \"Saved\"\n- text \"End\"\n- [4 more below]";
        let expected = [
            "= - button \"Menu\" [ref=r1]",
            "+ - text \"Three\"",
            "+ - textbox \"Name\" value=\"Ann\" [ref=r2]",
            "- - link \"Help\" [ref=r3]",
            "+ - text \"Saved\"",
            "+ - [4 more below]",
        ];
        let told = changes(old, new).unwrap();
        let mut lines: Vec<&str> = told.lines().collect();
        lines.sort_unstable();
        let mut sorted = expected;
        sorted.sort_unstable();
        assert_eq!(lines, sorted, "{told}");
        assert!(told.starts_with(expected[0]), "{told}");
    }

    #[test]
    fn a_text_of_the_page_that_names_a_ref_is_told_when_it_goes() {
        let button = "- button \"Go\" [ref=r1]";
        for text in [
            "- text \"press [ref=r1] to pay\"",
            "- text \"say \\\"[ref=r1]\\\"\"",
        ] {
            let told = changes(&format!("{text}\n{button}"), button).unwrap();
            assert_eq!(told, format!("- {text}"));
            let told = changes(&format!("{button}\n{text}"), text).unwrap();
            assert_eq!(told, format!("- {button}"));
        }
        assert_eq!(
            ref_in("- button \"a [ref=r1]\" [ref=r2] (click-scan)"),
            Some("[ref=r2]")
        );
    }

    #[test]
    fn a_note_on_what_is_left_out_that_is_gone_is_told() {
        let old = "- text \"One\"\n[48 more below]";
        assert_eq!(changes(old, "- text \"One\"").unwrap(), "- [48 more below]");
        assert_eq!(
            changes(old, "- text \"One\"\n[7 more below]").unwrap(),
            "+ [7 more below]"
        );
    }

    #[test]
    fn rows_in_another_order_are_a_change() {
        let old = "- text \"Ann\"\n- button \"Delete\" [ref=r1]\n- text \"Bob\"\n- button \"Delete\" [ref=r2]";
        let new = "- text \"Bob\"\n- button \"Delete\" [ref=r2]\n- text \"Ann\"\n- button \"Delete\" [ref=r1]";
        let told = changes(old, new).unwrap();
        assert!(told.contains("+ ") && told != NOTHING, "{told}");
    }

    #[test]
    fn a_masked_value_that_changed_is_no_change() {
        let field = |dots: &str| format!("- textbox \"Password\" value=\"{dots}\" [ref=r1]");
        let told = changes(&field("•••"), &field("••••••••")).unwrap();
        assert_eq!(told, NOTHING);
        let told = changes("- textbox \"Password\" [ref=r1]", &field("•••")).unwrap();
        assert_eq!(told, format!("+ {}", field("•••")));
    }

    #[test]
    fn too_much_to_compare_is_given_whole() {
        let lines = |word: &str| -> String { (0..1001).map(|i| format!("{word} {i}\n")).collect() };
        assert_eq!(changes(&lines("old"), &lines("new")), None);
    }
}
