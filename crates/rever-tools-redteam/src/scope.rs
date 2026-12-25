//! The `scope_*` tools and `lab_target`.
//!
//! The scope and the lab-target list themselves live in `rever-scope`, process
//! wide, because navigation, replay and the network fence consult the same state.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rever_core::approval::{LAB_SITE_LIMIT, LAB_SITES};
use rever_scope::fence::{clear_lab_hosts, get_lab_hosts, is_loopback_host, set_lab_hosts};
use rever_scope::scope::{
    ScopeState, add_scope_hosts, clear_scope, entry_of, get_scope, hostname_of, outside_scan_limit,
    scan_limit, scope_key, set_scope,
};
use rever_scope::scope_rules::get_rules;
use rever_tools_api::handoff::{APPROVAL_TIMEOUT, Approval, ApprovalDetail, approval_tab};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef, ToolRegistry};
use rever_tools_api::utils::{ToolResult, err, ok};
use serde_json::{Map, Value, json};

use crate::args::{strings, validate};
use crate::{active_url, no_args, pretty, schema};

pub fn register(registry: &mut ToolRegistry) {
    registry.register(ScopeStatus);
    registry.register(ScopeSet);
    registry.register(ScopeAdd);
    registry.register(ScopeClear);
    registry.register(LabTarget);
}

async fn current_target_host(ctx: &ToolContext) -> Option<String> {
    hostname_of(&active_url(ctx).await?)
}

/// How long the user's no about a lab target counts for the next question about it.
const NO_HOLDS: Duration = Duration::from_secs(300);

/// The sites the user did not open as lab targets, and when they said so.
#[derive(Default)]
struct Denied(Mutex<Vec<(String, Instant)>>);

impl Denied {
    fn sites(&self) -> MutexGuard<'_, Vec<(String, Instant)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn holds(&self, sites: &[String]) -> bool {
        let mut denied = self.sites();
        denied.retain(|(_, at)| at.elapsed() < NO_HOLDS);
        denied.iter().any(|(site, _)| sites.contains(site))
    }
}

/// Takes the hosts out of `hosts` that lie outside of the running scan's limit and returns
/// them. Outside of a scan every host stays.
fn take_refused(hosts: &mut Vec<String>) -> Vec<String> {
    let (refused, within) = std::mem::take(hosts)
        .into_iter()
        .partition(|host| outside_scan_limit(host));
    *hosts = within;
    refused
}

/// Takes the hosts out of `hosts` that `read` makes no host of and returns them. Without any
/// other it is the error of the call, which changed nothing then.
fn take_unread(
    hosts: &mut Vec<String>,
    read: impl Fn(&str) -> Option<String>,
) -> Result<Vec<String>, String> {
    let (readable, unread): (Vec<String>, Vec<String>) = std::mem::take(hosts)
        .into_iter()
        .partition(|host| read(host).is_some());
    *hosts = readable;
    if hosts.is_empty() && !unread.is_empty() {
        return Err(format!(
            "no valid hosts parsed from input: {}. Nothing was changed. Write each like example.com or https://example.com.",
            json!(unread)
        ));
    }
    Ok(unread)
}

/// What is said about hosts under `unread`.
const UNREAD_NOTE: &str = "No host can be read from what is under `unread`, so it was left out. Write each like example.com or https://example.com.";

/// Why a call during a scan added nothing.
const SCAN_NOTE: &str = "A scan is running. The app set its scope, and `scanLimit` is as far as it goes until the scan ends, whatever a page asks for. A call can make the scope narrower and never wider, and marks no new lab target. Hosts under `refused` were not added. Go on inside of the limit.";

/// Whose the rules under `userRules` are.
const RULES_NOTE: &str = "The user set `userRules` in the Scope editor. They hold on top of `domains` for everything you send, and only the user can change them.";

/// The tool result every scope tool ends with. `labHosts`, `note`, `unread` and what is said
/// about a running scan are left out when they have nothing to say, as `undefined` is by
/// JSON.stringify.
fn scope_state(refused: &[String], unread: &[String]) -> ToolResult {
    let ScopeState { domains, enabled } = get_scope();
    let lab_hosts = get_lab_hosts();
    let mut state = Map::new();
    state.insert("enabled".into(), json!(enabled));
    state.insert("domains".into(), json!(domains));
    if !lab_hosts.is_empty() {
        state.insert("labHosts".into(), json!(lab_hosts));
    }
    // As they hold: with the hosts named as `domains` and the findings name them.
    let rules = get_rules().as_read();
    let ruled = !(rules.include.is_empty() && rules.exclude.is_empty());
    let mut notes = Vec::new();
    if ruled {
        state.insert("userRules".into(), json!(rules));
        notes.push(RULES_NOTE);
    } else if !enabled {
        notes.push("No scope set — all hosts allowed.");
    }
    if let Some(limit) = scan_limit() {
        state.insert("scanLimit".into(), json!(limit));
        if !refused.is_empty() {
            state.insert("refused".into(), json!(refused));
        }
        notes = vec![SCAN_NOTE];
    }
    if !unread.is_empty() {
        state.insert("unread".into(), json!(unread));
        notes.push(UNREAD_NOTE);
    }
    if !notes.is_empty() {
        state.insert("note".into(), json!(notes.join(" ")));
    }
    ok(pretty(&state))
}

pub struct ScopeStatus;

impl Tool for ScopeStatus {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "scope_status",
            "Show the active target scope. When enabled, navigate/replay/repeater/intruder/burst refuse hosts outside these registrable domains. Empty = no enforcement (all hosts allowed).",
            no_args(),
        )
    }

    // No argument check: the TypeScript registered this tool without an input
    // schema, so whatever was sent was accepted.
    fn call<'a>(&'a self, _: &'a ToolContext, _: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { scope_state(&[], &[]) })
    }
}

pub struct ScopeSet;

impl Tool for ScopeSet {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "scope_set",
            "Set the target scope to the given hosts/URLs (stored as registrable domains, so subdomains like api./cdn. are included). Pass no hosts to scope to the current tab. Replaces any existing scope.",
            schema(
                json!({
                    "hosts": {
                        "description": "Hosts or URLs. Omit to use the current tab host.",
                        "type": "array",
                        "items": { "type": "string" }
                    }
                }),
                &[],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            let mut input = strings(&args, "hosts").unwrap_or_default();
            if input.is_empty() {
                let Some(host) = current_target_host(ctx).await else {
                    return err("no hosts given and no active tab to derive scope from");
                };
                input = vec![host];
            }
            let refused = take_refused(&mut input);
            // An empty list would lift the scope, that of a scan too.
            if input.is_empty() {
                return scope_state(&refused, &[]);
            }
            let unread = match take_unread(&mut input, entry_of) {
                Ok(unread) => unread,
                Err(refusal) => return err(refusal),
            };
            set_scope(&input);
            scope_state(&refused, &unread)
        })
    }
}

pub struct ScopeAdd;

impl Tool for ScopeAdd {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "scope_add",
            "Add hosts/URLs to the current scope (registrable domains).",
            schema(
                json!({
                    "hosts": {
                        "minItems": 1,
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Hosts or URLs to allow"
                    }
                }),
                &["hosts"],
            ),
        )
    }

    fn call<'a>(&'a self, _: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            let mut hosts = strings(&args, "hosts").unwrap_or_default();
            let refused = take_refused(&mut hosts);
            let unread = match take_unread(&mut hosts, entry_of) {
                Ok(unread) => unread,
                Err(refusal) => return err(refusal),
            };
            add_scope_hosts(&hosts);
            scope_state(&refused, &unread)
        })
    }
}

pub struct ScopeClear;

impl Tool for ScopeClear {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "scope_clear",
            "Clear the scope (disables enforcement — all hosts allowed again).",
            no_args(),
        )
    }

    // No argument check: registered without an input schema, like scope_status.
    fn call<'a>(&'a self, _: &'a ToolContext, _: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            match scan_limit() {
                Some(limit) => drop(set_scope(&limit)),
                None => clear_scope(),
            }
            scope_state(&[], &[])
        })
    }
}

/// Ask the user before the fence lets writes through to `hosts`. An agent only asks:
/// whoever owns the site says yes. Loopback is open as it is, and a host that is marked
/// already had its yes.
async fn ask_for_lab_hosts(ctx: &ToolContext, hosts: &[String]) -> Result<(), String> {
    let marked = get_lab_hosts();
    let mut sites: Vec<String> = Vec::new();
    for site in hosts.iter().filter_map(|host| scope_key(host)) {
        let open = is_loopback_host(&format!("http://{site}/")) || marked.contains(&site);
        if !open && !sites.contains(&site) {
            sites.push(site);
        }
    }
    if sites.is_empty() {
        return Ok(());
    }
    let long = |site: &String| site.chars().count() > LAB_SITE_LIMIT;
    if sites.len() > LAB_SITES || sites.iter().any(long) {
        return Err(format!(
            "The user can be asked about {LAB_SITES} hosts at once, each of at most {LAB_SITE_LIMIT} characters. Nothing was asked or marked."
        ));
    }
    let names = sites.join(", ");
    let denied = ctx.state::<Denied>();
    if denied.holds(&sites) {
        return Err(format!(
            "The user said no to writes to {names} less than 5 minutes ago. Nothing was asked or marked."
        ));
    }
    let tabs = ctx.browser.tabs().await?;
    let tab = approval_tab(&tabs)
        .ok_or("No visible tab can show the user the question. Nothing was asked or marked.")?;
    let detail = ApprovalDetail::LabTarget {
        sites: sites.clone(),
    };
    match ctx
        .browser
        .request_user_approval(tab, detail, APPROVAL_TIMEOUT)
        .await?
    {
        // It may have been asked for before a scan started, which keeps the marks it found.
        Approval::Allowed if scan_limit().is_some() => {
            Err("A scan started meanwhile. Nothing was marked. Ask again when it is done.".into())
        }
        Approval::Allowed => Ok(()),
        Approval::Denied => {
            let now = Instant::now();
            denied
                .sites()
                .extend(sites.into_iter().map(|site| (site, now)));
            Err(format!(
                "The user did not allow writes to {names}. The fence still holds them. Do not ask again for this task."
            ))
        }
        Approval::TimedOut => Err(format!(
            "The user did not answer in 2 minutes. The fence still holds the writes to {names}."
        )),
    }
}

pub struct LabTarget;

impl Tool for LabTarget {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "lab_target",
            "Mark EXTRA (non-loopback) hosts as disposable LAB targets so the capture-not-send fence steps aside for them: POST/PUT/PATCH/DELETE pass through to the real server instead of being answered with a synthetic 204, letting the red team CONFIRM mutation-only vulns (SSTI, SQLi/cmd-injection via POST) instead of stopping at \"candidate\". Loopback (localhost / 127.x / ::1) is ALREADY a lab target by default, so you only need this for a non-loopback host the user owns and lets you mutate (e.g. an authorized staging domain). The user is asked on the pill each time, and no host is marked unless they press Allow. Name at most 3 hosts. Pass no hosts to use the current tab; pass clear:true to drop the extra hosts.",
            schema(
                json!({
                    "hosts": {
                        "description": "Hosts or URLs. Omit to use the current tab host.",
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "clear": {
                        "description": "Clear all lab targets (re-fence every host).",
                        "type": "boolean"
                    }
                }),
                &[],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            if args.get("clear").and_then(Value::as_bool) == Some(true) {
                clear_lab_hosts();
                return scope_state(&[], &[]);
            }
            let mut input = strings(&args, "hosts").unwrap_or_default();
            // A marked host takes every write and every raw request, and it vouches for its
            // neighbours. So a scan keeps the marks that were there when it started.
            if scan_limit().is_some() {
                return scope_state(&input, &[]);
            }
            if input.is_empty() {
                // With its port: another one of the same address is another app.
                let page = active_url(ctx).await;
                let Some(page) = page.filter(|url| hostname_of(url).is_some()) else {
                    return err("no hosts given and no active tab to derive a lab target from");
                };
                input = vec![page];
            }
            let unread = match take_unread(&mut input, scope_key) {
                Ok(unread) => unread,
                Err(refusal) => return err(refusal),
            };
            if let Err(refusal) = ask_for_lab_hosts(ctx, &input).await {
                return err(refusal);
            }
            set_lab_hosts(&input);
            scope_state(&[], &unread)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rever_scope::fence::is_lab_host;
    use rever_scope::scope::scope_block_for_url;
    use rever_tools_api::tool::{Browser, PageInfo, TabInfo};

    use super::*;
    use crate::testing::{TempDir, TwoTabs, call, isolated};

    /// The user looks at `url` and gives every question the same answer.
    struct User {
        url: &'static str,
        answer: Approval,
        asked: Mutex<Vec<String>>,
    }

    impl User {
        fn new(url: &'static str, answer: Approval) -> Arc<Self> {
            Arc::new(Self {
                url,
                answer,
                asked: Mutex::default(),
            })
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl Browser for User {
        fn page(&self) -> BoxFuture<'_, Result<PageInfo, String>> {
            let url = self.url.to_owned();
            Box::pin(async move {
                Ok(PageInfo {
                    url,
                    title: String::new(),
                })
            })
        }

        fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
            let tab = TabInfo {
                number: 4,
                url: self.url.to_owned(),
                active: true,
                ..TabInfo::default()
            };
            Box::pin(async move { Ok(vec![tab]) })
        }

        fn request_user_approval(
            &self,
            number: u32,
            detail: ApprovalDetail,
            _timeout: Duration,
        ) -> BoxFuture<'_, Result<Approval, String>> {
            let question = format!("t{number} {detail:?}");
            self.asked.lock().unwrap().push(question);
            Box::pin(async { Ok(self.answer) })
        }
    }

    /// An agent only asks. The writes to a real site go out after the user's yes.
    #[tokio::test]
    async fn lab_target_marks_a_site_only_after_the_user_allowed_it() {
        let _serial = isolated();
        let dir = TempDir::new();
        let hosts = json!({ "hosts": ["https://staging.example.com/app", "10.0.0.5:8443"] });
        for (args, answer) in [
            (hosts.clone(), Approval::Allowed),
            (hosts.clone(), Approval::Denied),
            (hosts, Approval::TimedOut),
            // The page in front, as it is without hosts.
            (json!({}), Approval::Denied),
        ] {
            clear_lab_hosts();
            let user = User::new("https://bank.example.com/", answer);
            let ctx = dir.ctx_on(user.clone());
            let (is_error, text) = call(&LabTarget, &ctx, args).await;
            let asked = user.asked();
            assert_eq!(asked.len(), 1, "{text}");
            // What the fence opens is the whole site, and the question says so.
            assert!(asked[0].contains("\"example.com\""), "{asked:?}");
            let allowed = answer == Approval::Allowed;
            assert_eq!(is_error, !allowed, "{text}");
            assert_eq!(is_lab_host("https://example.com/"), allowed);
            assert_eq!(is_lab_host("http://10.0.0.5:8443/"), allowed);
        }
    }

    #[tokio::test]
    async fn a_no_about_a_lab_target_is_not_asked_again_at_once() {
        let _serial = isolated();
        let dir = TempDir::new();
        let user = User::new("https://10.0.0.5:8443/x", Approval::Denied);
        let ctx = dir.ctx_on(user.clone());
        for args in [json!({}), json!({ "hosts": ["10.0.0.5:8443", "b.test"] })] {
            let (is_error, text) = call(&LabTarget, &ctx, args).await;
            assert!(is_error, "{text}");
        }
        // The page in front with its port, once.
        let asked = user.asked();
        assert!(
            asked.len() == 1 && asked[0].contains("10.0.0.5:8443"),
            "{asked:?}"
        );
        assert!(get_lab_hosts().is_empty());
    }

    #[tokio::test]
    async fn lab_target_asks_about_new_sites_alone_and_never_about_this_computer() {
        let _serial = isolated();
        let dir = TempDir::new();
        let user = User::new("https://a.test/", Approval::Allowed);
        let ctx = dir.ctx_on(user.clone());
        for hosts in [
            json!([
                "localhost:3000",
                "127.0.0.1:8080",
                "http://[::1]:9/",
                "x.localhost"
            ]),
            json!(["!!!"]),
        ] {
            call(&LabTarget, &ctx, json!({ "hosts": hosts })).await;
            assert!(user.asked().is_empty(), "{:?}", user.asked());
        }
        for _ in 0..2 {
            call(&LabTarget, &ctx, json!({ "hosts": ["www.a.test"] })).await;
        }
        assert_eq!(user.asked().len(), 1);
        call(&LabTarget, &ctx, json!({ "hosts": ["a.test", "b.test"] })).await;
        let asked = user.asked();
        let second = &asked[1];
        assert!(
            second.contains("b.test") && !second.contains("a.test"),
            "{asked:?}"
        );
        // More than the pill can show whole.
        let long = format!("{}.test", "a".repeat(60));
        for hosts in [
            json!(["1.test", "2.test", "3.test", "4.test"]),
            json!([long]),
        ] {
            let (is_error, text) = call(&LabTarget, &ctx, json!({ "hosts": hosts })).await;
            assert!(is_error && text.contains("Nothing was asked"), "{text}");
        }
        assert_eq!(user.asked().len(), 2);
        assert_eq!(get_lab_hosts(), ["a.test", "b.test"]);
        // No tab to ask in.
        let (is_error, _) = call(&LabTarget, &dir.ctx(None), json!({ "hosts": ["c.test"] })).await;
        assert!(is_error && !is_lab_host("https://c.test/"));
    }

    #[tokio::test]
    async fn the_status_shows_the_rules_of_the_user() {
        use rever_scope::scope_rules::{ScopeRules, clear_rules, set_rules};
        let _serial = isolated();
        let dir = TempDir::new();
        // A host no other test of this process sends to.
        set_rules(ScopeRules {
            include: Vec::new(),
            exclude: vec!["kept.example.test/pay*".to_owned()],
        });
        let ctx = dir.ctx(None);
        let (_, text) = call(&ScopeStatus, &ctx, json!({})).await;
        call(&ScopeSet, &ctx, json!({ "hosts": ["kept.example.test"] })).await;
        let block = scope_block_for_url(Some("https://kept.example.test/pay"));
        clear_rules();
        let state: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            state["userRules"]["exclude"],
            json!(["kept.example.test/pay*"])
        );
        assert_eq!(state["note"], RULES_NOTE);
        assert!(block.is_some_and(|block| block.contains("Only the user")));
    }

    const OFF: &str = r#"{
  "enabled": false,
  "domains": [],
  "note": "No scope set — all hosts allowed."
}"#;

    #[tokio::test]
    async fn reports_all_hosts_allowed_when_no_scope() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        // Registered without a schema: any arguments are accepted, even none.
        assert_eq!(
            call(&ScopeStatus, &ctx, Value::Null).await,
            (false, OFF.into())
        );
    }

    #[tokio::test]
    async fn scope_set_folds_hosts_to_registrable_domains_and_replaces_scope() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        set_scope(&["old.test"]);
        let args =
            json!({ "hosts": ["https://api.example.com/v1", "cdn.example.com", "localhost:8080"] });
        let expected = r#"{
  "enabled": true,
  "domains": [
    "example.com",
    "localhost:8080"
  ]
}"#;
        assert_eq!(call(&ScopeSet, &ctx, args).await, (false, expected.into()));
        assert_eq!(
            call(&ScopeStatus, &ctx, json!({})).await,
            (false, expected.into())
        );
        // The scope the tool set is the one navigation is checked against.
        assert!(scope_block_for_url(Some("https://old.test/")).is_some());
        assert!(scope_block_for_url(Some("https://www.example.com/")).is_none());
    }

    #[tokio::test]
    async fn scope_set_without_hosts_uses_current_tab_host() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx(Some("https://shop.example.co.kr/cart?x=1"));
        let expected = r#"{
  "enabled": true,
  "domains": [
    "example.co.kr"
  ]
}"#;
        assert_eq!(
            call(&ScopeSet, &ctx, json!({})).await,
            (false, expected.into())
        );
        // An empty list counts as "no hosts" too.
        clear_scope();
        let args = json!({ "hosts": [] });
        assert_eq!(call(&ScopeSet, &ctx, args).await, (false, expected.into()));
    }

    /// What each call leaves as the scope while a scan runs on localhost:8099, and which
    /// hosts its answer names as refused.
    #[tokio::test]
    async fn a_scan_can_narrow_its_scope_and_never_widen_it() {
        let _serial = isolated();
        let dir = TempDir::new();
        // The page in front is not the target.
        let ctx = dir.ctx(Some("https://evil.test/"));
        let app = ["localhost:8099", "shop.test"];
        let set: &dyn Tool = &ScopeSet;
        let add: &dyn Tool = &ScopeAdd;
        let clear: &dyn Tool = &ScopeClear;
        for (tool, args, scope, refused) in [
            (
                set,
                json!({ "hosts": ["evil.test"] }),
                &app[..],
                json!(["evil.test"]),
            ),
            (set, json!({}), &app[..], json!(["evil.test"])),
            (
                set,
                json!({ "hosts": ["localhost"] }),
                &app[..],
                json!(["localhost"]),
            ),
            (set, json!({ "hosts": ["!!!"] }), &app[..], json!(["!!!"])),
            (
                set,
                json!({ "hosts": ["shop.test", "evil.test"] }),
                &app[1..],
                json!(["evil.test"]),
            ),
            (
                add,
                json!({ "hosts": ["127.0.0.1:8098", "api.shop.test"] }),
                &app[..],
                json!(["127.0.0.1:8098"]),
            ),
            (clear, json!({}), &app[..], Value::Null),
        ] {
            rever_scope::scope::begin_scan_scope(&app);
            let (is_error, text) = call(tool, &ctx, args.clone()).await;
            let answer: Value = serde_json::from_str(&text).unwrap();
            assert!(!is_error, "{args}: {text}");
            assert_eq!(get_scope().domains, scope, "{args}");
            assert_eq!(answer["refused"], refused, "{args}");
            assert_eq!(answer["scanLimit"], json!(app), "{args}");
            assert_eq!(answer["note"], SCAN_NOTE, "{args}");
        }
        // Narrowed once, the way back ends at the limit too.
        rever_scope::scope::set_scope(&["shop.test"]);
        call(&ScopeClear, &ctx, Value::Null).await;
        assert_eq!(get_scope().domains, app);
        // After the scan the same call does what it always did.
        rever_scope::scope::end_scan_scope(&["owner.test"]);
        call(&ScopeAdd, &ctx, json!({ "hosts": ["evil.test"] })).await;
        assert_eq!(get_scope().domains, ["owner.test", "evil.test"]);
    }

    /// A marked host takes raw requests and writes, so a page may not talk a scan into it.
    #[tokio::test]
    async fn a_scan_marks_no_lab_target() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx(Some("https://evil.test/"));
        set_lab_hosts(&["localhost:8099"]);
        rever_scope::scope::begin_scan_scope(&["localhost:8099"]);
        for args in [json!({ "hosts": ["evil.test"] }), json!({})] {
            let (_, text) = call(&LabTarget, &ctx, args).await;
            assert!(text.contains(SCAN_NOTE), "{text}");
            assert_eq!(get_lab_hosts(), ["localhost:8099"]);
        }
        call(&LabTarget, &ctx, json!({ "clear": true })).await;
        assert!(get_lab_hosts().is_empty());
    }

    // What goes into the fence is the page the user looks at, whoever asks.
    #[tokio::test]
    async fn without_hosts_the_scope_and_the_lab_target_are_the_tab_in_front() {
        use rever_tools_api::caller::as_external;
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx_on(Arc::new(TwoTabs {
            front: "https://shop.example.com/cart",
            held: "https://other.example.org/page",
        }));
        for (is_error, _) in [
            as_external(call(&ScopeSet, &ctx, json!({}))).await,
            as_external(call(&LabTarget, &ctx, json!({}))).await,
        ] {
            assert!(!is_error);
        }
        assert_eq!(get_scope().domains, ["example.com"]);
        assert_eq!(get_lab_hosts(), ["example.com"]);
    }

    #[tokio::test]
    async fn scope_set_without_hosts_or_tab_is_error() {
        let _serial = isolated();
        let dir = TempDir::new();
        let no_tab = dir.ctx(None);
        let refusal = "no hosts given and no active tab to derive scope from";
        assert_eq!(
            call(&ScopeSet, &no_tab, json!({})).await,
            (true, refusal.into())
        );
        assert!(!get_scope().enabled);
    }

    #[tokio::test]
    async fn tab_url_without_host_errors_like_no_tab() {
        let _serial = isolated();
        let dir = TempDir::new();
        // What the TypeScript answered for a tab at these URLs.
        for url in ["", "file:///x/y"] {
            let ctx = dir.ctx(Some(url));
            assert_eq!(
                call(&ScopeSet, &ctx, json!({})).await,
                (
                    true,
                    "no hosts given and no active tab to derive scope from".into()
                ),
                "{url}"
            );
            assert_eq!(
                call(&LabTarget, &ctx, json!({ "hosts": [] })).await,
                (
                    true,
                    "no hosts given and no active tab to derive a lab target from".into()
                ),
                "{url}"
            );
        }
        assert!(!get_scope().enabled);
        assert!(get_lab_hosts().is_empty());
        // A URL without `//` is read as a bare host, scheme and all, there too.
        let blank = dir.ctx(Some("about:blank"));
        let (is_error, _) = call(&ScopeSet, &blank, json!({})).await;
        assert!(!is_error);
        assert_eq!(get_scope().domains, ["about"]);
    }

    #[tokio::test]
    async fn scope_set_without_a_host_it_can_read_is_an_error_and_the_scope_stays() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        set_scope(&["old.test"]);
        // An empty scope would open every host. `shop*.com` is of many sites.
        for tool in [&ScopeSet as &dyn Tool, &ScopeAdd] {
            let args = json!({ "hosts": ["!!!", "", "shop*.com"] });
            let (is_error, text) = call(tool, &ctx, args).await;
            let named = r#"no valid hosts parsed from input: ["!!!","","shop*.com"]. "#;
            assert!(is_error && text.starts_with(named), "{text}");
            assert_eq!(get_scope().domains, ["old.test"]);
        }
    }

    /// A finding, the scope and the report say one name for a host, however it was typed.
    #[tokio::test]
    async fn a_host_has_one_name_in_the_scope_the_findings_and_the_report() {
        use rever_scope::scope_rules::{ScopeRules, clear_rules, set_rules};

        use crate::findings::{FindingAdd, FindingExport};
        const NAME: &str = "xn--bj0bj06e.kr";
        let _serial = isolated();
        let dir = TempDir::new();
        // The tab in front is another site.
        let ctx = dir.ctx(Some("https://other.test/"));
        // No include rule: it would keep the other tests of this process from their hosts.
        set_rules(ScopeRules {
            include: Vec::new(),
            exclude: vec!["https://\u{d55c}\u{ae00}.kr:8443/logout*".to_owned()],
        });
        let hosts = json!({ "hosts": ["\u{d55c}\u{ae00}.kr"] });
        let (_, text) = call(&ScopeSet, &ctx, hosts).await;
        clear_rules();
        let state: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(state["domains"], json!([NAME]));
        let rule = json!([format!("{NAME}:8443/logout*")]);
        assert_eq!(state["userRules"]["exclude"], rule);

        let found = json!({
            "title": "open list", "body": "b", "url": "https://\u{d55c}\u{ae00}.kr/shop/list"
        });
        let (is_error, text) = call(&FindingAdd, &ctx, found).await;
        assert!(!is_error, "{text}");
        for site in ["\u{d55c}\u{ae00}.kr", "https://\u{d55c}\u{ae00}.kr/", NAME] {
            let (_, report) = call(&FindingExport, &ctx, json!({ "site": site })).await;
            assert!(report.contains(&format!("_site: {NAME}_")), "{report}");
            assert!(report.contains("open list"), "{report}");
        }
        // What names no host is not the site of the tab in front.
        let (is_error, text) = call(&FindingExport, &ctx, json!({ "site": "!!!" })).await;
        assert!(is_error && text.contains("names no host"), "{text}");
    }

    #[tokio::test]
    async fn a_host_that_cannot_be_read_is_named_beside_the_others() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let args = json!({ "hosts": ["https://a.test/x", "b c", "api.*.example.com"] });
        let (is_error, text) = call(&ScopeSet, &ctx, args).await;
        let state: Value = serde_json::from_str(&text).unwrap();
        assert!(!is_error);
        assert_eq!(state["domains"], json!(["a.test", "example.com"]));
        assert_eq!(state["unread"], json!(["b c"]));
        assert_eq!(state["note"], UNREAD_NOTE);
        // The user is asked about no host that cannot be marked.
        let user = User::new("https://a.test/", Approval::Allowed);
        let ctx = dir.ctx_on(user.clone());
        let args = json!({ "hosts": ["b c", "api.*.example.com"] });
        let (is_error, _) = call(&LabTarget, &ctx, args).await;
        assert!(is_error && user.asked().is_empty());
    }

    #[tokio::test]
    async fn scope_set_rejects_mistyped_arguments_and_leaves_scope_untouched() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        set_scope(&["old.test"]);
        let (is_error, text) = call(&ScopeSet, &ctx, json!({ "hosts": "a.test" })).await;
        assert!(is_error);
        assert!(text.starts_with("Input validation error: Invalid arguments for tool scope_set: "));
        assert!(text.contains("Invalid input: expected array, received string"));
        assert_eq!(get_scope().domains, ["old.test"]);
    }

    #[tokio::test]
    async fn scope_add_extends_scope_without_duplicates() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        set_scope(&["example.com"]);
        let args = json!({ "hosts": ["api.example.com", "https://other.test/x", "!!!"] });
        let expected = r#"{
  "enabled": true,
  "domains": [
    "example.com",
    "other.test"
  ],
  "unread": [
    "!!!"
  ],
  "note": "No host can be read from what is under `unread`, so it was left out. Write each like example.com or https://example.com."
}"#;
        assert_eq!(call(&ScopeAdd, &ctx, args).await, (false, expected.into()));
    }

    #[tokio::test]
    async fn scope_add_rejects_empty_or_missing_list() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx(Some("https://example.com/"));
        let (is_error, text) = call(&ScopeAdd, &ctx, json!({ "hosts": [] })).await;
        assert!(is_error);
        assert!(text.contains("Too small: expected array to have >=1 items"));
        let (is_error, text) = call(&ScopeAdd, &ctx, json!({})).await;
        assert!(is_error);
        assert!(text.contains("Invalid input: expected array, received undefined"));
        assert!(!get_scope().enabled);
    }

    #[tokio::test]
    async fn scope_clear_disables_scope_and_keeps_lab_hosts() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        set_scope(&["example.com"]);
        set_lab_hosts(&["staging.example.com"]);
        let expected = r#"{
  "enabled": false,
  "domains": [],
  "labHosts": [
    "example.com"
  ],
  "note": "No scope set — all hosts allowed."
}"#;
        assert_eq!(
            call(&ScopeClear, &ctx, Value::Null).await,
            (false, expected.into())
        );
    }

    #[tokio::test]
    async fn lab_target_marks_hosts_as_lab_and_shows_them_in_status() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx_on(User::new("https://a.test/", Approval::Allowed));
        let args = json!({ "hosts": ["https://staging.example.com/app", "10.0.0.5:8443"] });
        let expected = r#"{
  "enabled": false,
  "domains": [],
  "labHosts": [
    "example.com",
    "10.0.0.5:8443"
  ],
  "note": "No scope set — all hosts allowed."
}"#;
        assert_eq!(call(&LabTarget, &ctx, args).await, (false, expected.into()));
        // The fence reads the same list.
        assert!(is_lab_host("https://api.example.com/x"));
        assert!(is_lab_host("http://10.0.0.5:8443/x"));
        assert!(!is_lab_host("http://10.0.0.5:9000/x"));
        assert!(!is_lab_host("https://other.test/"));
    }

    #[tokio::test]
    async fn lab_target_without_hosts_uses_current_tab_and_errors_without_tab() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx_on(User::new(
            "https://staging.example.com/app",
            Approval::Allowed,
        ));
        let (is_error, _) = call(&LabTarget, &ctx, json!({})).await;
        assert!(!is_error);
        assert_eq!(get_lab_hosts(), ["example.com"]);

        clear_lab_hosts();
        let no_tab = dir.ctx(None);
        assert_eq!(
            call(&LabTarget, &no_tab, json!({ "clear": false })).await,
            (
                true,
                "no hosts given and no active tab to derive a lab target from".into()
            )
        );
        assert!(get_lab_hosts().is_empty());
    }

    #[tokio::test]
    async fn lab_target_without_a_host_it_can_read_is_an_error_and_the_list_stays() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        set_lab_hosts(&["staging.example.com"]);
        let (is_error, text) = call(&LabTarget, &ctx, json!({ "hosts": ["!!!"] })).await;
        let named = r#"no valid hosts parsed from input: ["!!!"]. "#;
        assert!(is_error && text.starts_with(named), "{text}");
        assert_eq!(get_lab_hosts(), ["example.com"]);
    }

    #[tokio::test]
    async fn lab_target_clear_wins_over_hosts_and_removes_all_lab_hosts() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        set_lab_hosts(&["staging.example.com"]);
        let args = json!({ "clear": true, "hosts": ["other.test"] });
        assert_eq!(call(&LabTarget, &ctx, args).await, (false, OFF.into()));
        assert!(get_lab_hosts().is_empty());
        assert!(!is_lab_host("https://staging.example.com/"));
    }
}
