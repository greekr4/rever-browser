//! The `scope_*` tools and `lab_target`.
//!
//! The scope and the lab-target list themselves live in `rever-scope`, process
//! wide, because navigation, replay and the network fence consult the same state.

use rever_scope::fence::{clear_lab_hosts, get_lab_hosts, set_lab_hosts};
use rever_scope::scope::{
    ScopeState, add_scope_hosts, clear_scope, get_scope, hostname_of, outside_scan_limit,
    scan_limit, set_scope,
};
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

/// Takes the hosts out of `hosts` that lie outside of the running scan's limit and returns
/// them. Outside of a scan every host stays.
fn take_refused(hosts: &mut Vec<String>) -> Vec<String> {
    let (refused, within) = std::mem::take(hosts)
        .into_iter()
        .partition(|host| outside_scan_limit(host));
    *hosts = within;
    refused
}

/// Why a call during a scan added nothing.
const SCAN_NOTE: &str = "A scan is running. The app set its scope, and `scanLimit` is as far as it goes until the scan ends, whatever a page asks for. A call can make the scope narrower and never wider, and marks no new lab target. Hosts under `refused` were not added. Go on inside of the limit.";

/// The tool result every scope tool ends with. `labHosts`, `note` and what is said about
/// a running scan are left out when they have nothing to say, as `undefined` is by
/// JSON.stringify.
fn scope_state(refused: &[String]) -> ToolResult {
    let ScopeState { domains, enabled } = get_scope();
    let lab_hosts = get_lab_hosts();
    let mut state = Map::new();
    state.insert("enabled".into(), json!(enabled));
    state.insert("domains".into(), json!(domains));
    if !lab_hosts.is_empty() {
        state.insert("labHosts".into(), json!(lab_hosts));
    }
    if !enabled {
        state.insert("note".into(), json!("No scope set — all hosts allowed."));
    }
    if let Some(limit) = scan_limit() {
        state.insert("scanLimit".into(), json!(limit));
        if !refused.is_empty() {
            state.insert("refused".into(), json!(refused));
        }
        state.insert("note".into(), json!(SCAN_NOTE));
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
        Box::pin(async move { scope_state(&[]) })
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
            // An empty list would lift the scope of the scan.
            if input.is_empty() && !refused.is_empty() {
                return scope_state(&refused);
            }
            let domains = set_scope(&input);
            if domains.is_empty() {
                return err("no valid hosts parsed from input");
            }
            scope_state(&refused)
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
            add_scope_hosts(&hosts);
            scope_state(&refused)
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
            scope_state(&[])
        })
    }
}

pub struct LabTarget;

impl Tool for LabTarget {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "lab_target",
            "Mark EXTRA (non-loopback) hosts as disposable LAB targets so the capture-not-send fence steps aside for them: POST/PUT/PATCH/DELETE pass through to the real server instead of being answered with a synthetic 204, letting the red team CONFIRM mutation-only vulns (SSTI, SQLi/cmd-injection via POST) instead of stopping at \"candidate\". Loopback (localhost / 127.x / ::1) is ALREADY a lab target by default, so you only need this for a non-loopback host you own and are authorized to mutate (e.g. an authorized staging domain). Pass no hosts to use the current tab; pass clear:true to drop the extra hosts.",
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
                return scope_state(&[]);
            }
            let mut input = strings(&args, "hosts").unwrap_or_default();
            // A marked host takes every write and every raw request, and it vouches for its
            // neighbours. So a scan keeps the marks that were there when it started.
            if scan_limit().is_some() {
                return scope_state(&input);
            }
            if input.is_empty() {
                let Some(host) = current_target_host(ctx).await else {
                    return err("no hosts given and no active tab to derive a lab target from");
                };
                input = vec![host];
            }
            let lab = set_lab_hosts(&input);
            if lab.is_empty() {
                return err("no valid hosts parsed from input");
            }
            scope_state(&[])
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rever_scope::fence::is_lab_host;
    use rever_scope::scope::scope_block_for_url;

    use super::*;
    use crate::testing::{TempDir, TwoTabs, call, isolated};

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
    async fn scope_set_errors_without_parsable_hosts_and_scope_is_cleared() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        set_scope(&["old.test"]);
        let args = json!({ "hosts": ["!!!", ""] });
        assert_eq!(
            call(&ScopeSet, &ctx, args).await,
            (true, "no valid hosts parsed from input".into())
        );
        // As in the TypeScript, the replacement has already happened by then.
        assert!(!get_scope().enabled);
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
  ]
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
        let ctx = dir.ctx(None);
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
        let ctx = dir.ctx(Some("https://staging.example.com/app"));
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
    async fn lab_target_errors_without_parsable_hosts_and_list_is_cleared() {
        let _serial = isolated();
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        set_lab_hosts(&["staging.example.com"]);
        assert_eq!(
            call(&LabTarget, &ctx, json!({ "hosts": ["!!!"] })).await,
            (true, "no valid hosts parsed from input".into())
        );
        assert!(get_lab_hosts().is_empty());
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
