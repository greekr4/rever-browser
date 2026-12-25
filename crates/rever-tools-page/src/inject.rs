//! JavaScript snippets saved per host glob, plus a one-shot run in the current page.
//!
//! Every page gets the snippets that are on as init scripts ([`page_scripts`]), in every tab
//! and after a restart: a page is told its scripts before its first document, and nobody
//! knows then where a redirect will end. So each one looks at the host of its document
//! itself.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rever_core::approval::SITE_LIMIT;
use rever_core::kept_file;
use rever_core::kept_list::KeptList;
use rever_scope::scope_rules::{ScopeRules, get_rules};
use rever_tools_api::handoff::{APPROVAL_TIMEOUT, Approval, ApprovalDetail, approval_tab};
use rever_tools_api::tool::{ToolContext, ToolDef, ToolRegistry};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::site_data::DENY_HOLD;
use crate::{js_str, no_args, pretty, schema};

pub fn register(registry: &mut ToolRegistry) {
    registry.register(InjectAdd);
    registry.register(InjectList);
    registry.register(InjectRemove);
    registry.register(InjectToggle);
    registry.register(InjectRunNow);
}

// A field missing from the file reads as empty or false, as loosely as the
// TypeScript treated a hand-edited entry.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Snippet {
    pub id: String,
    pub name: String,
    pub host_glob: String,
    pub code: String,
    pub enabled: bool,
}

#[derive(Default)]
pub struct InjectState {
    /// Held while the snippets file is read, changed and written back. The TypeScript
    /// did that synchronously, so two calls could never interleave and lose a snippet.
    file: Mutex<()>,
    /// When the user last said no to a snippet ([`ask_for_own_tabs`]).
    denied: Mutex<Option<Instant>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

const SNIPPETS_FILE: &str = "injected-snippets.json";

fn snippets_path(ctx: &ToolContext) -> PathBuf {
    ctx.data_dir.join(SNIPPETS_FILE)
}

/// A missing file is an empty list. One that is there and cannot be read is an error, or the
/// next save would take its place.
fn read_snippets(path: &Path) -> std::io::Result<Vec<Snippet>> {
    read_list(path).map(|(snippets, _)| snippets)
}

/// [`read_snippets`], and the entries that cannot be read: they go back with the next save.
fn read_list(path: &Path) -> std::io::Result<(Vec<Snippet>, KeptList)> {
    let list = kept_file::read_json::<Vec<Value>>(path)?;
    Ok(KeptList::read(list.unwrap_or_default()))
}

/// A missing or unreadable file is an empty list.
fn load_snippets(data_dir: &Path) -> Vec<Snippet> {
    read_snippets(&data_dir.join(SNIPPETS_FILE)).unwrap_or_else(|error| {
        eprintln!("[inject] cannot read {SNIPPETS_FILE}: {error}");
        Vec::new()
    })
}

/// What `inject_list` says of the entries that cannot be read.
fn unread(ctx: &ToolContext) -> impl Iterator<Item = Value> {
    const WHY: &str = "This version cannot read it, so it runs nowhere. It stays saved as it is.";
    let (_, kept) = read_list(&snippets_path(ctx)).unwrap_or_default();
    let names = kept.unread().into_iter();
    names.map(|name| json!({ "name": name, "unreadable": WHY }))
}

/// Load the snippets, apply `change`, and save them unless it failed. A file that could not
/// be read gets another name first, so that the save does not replace it: that name is the
/// answer.
fn change_snippets(
    ctx: &ToolContext,
    change: impl FnOnce(&mut Vec<Snippet>) -> Result<(), String>,
) -> Result<Option<String>, String> {
    let state = ctx.state::<InjectState>();
    let _guard = lock(&state.file);
    let path = snippets_path(ctx);
    let read = read_list(&path);
    let broken = read.is_err();
    let (mut snippets, kept) = read.unwrap_or_default();
    change(&mut snippets)?;
    let text = kept
        .write(&snippets)
        .and_then(|list| serde_json::to_string_pretty(&list))
        .map_err(|error| error.to_string())?;
    kept_file::save(&path, text.as_bytes(), broken)
        .map_err(|error| format!("cannot write {SNIPPETS_FILE}: {error}"))
}

/// The glob as the JavaScript regex the TypeScript built from it: `*` is any run of
/// characters, the characters it escaped are literal, and because it did not escape `?`, a
/// `?` makes the character before it optional (or the `*` or `?` before it lazy). `None` for a `?` with nothing to repeat, which `new RegExp` throws at:
/// such a glob matches nothing.
fn host_pattern(host_glob: &str) -> Option<String> {
    // What a `?` would apply to: nothing (0), an atom (1), or a quantifier (2).
    let mut repeatable = 0;
    let mut pattern = String::from("^");
    for ch in host_glob.chars() {
        match ch {
            '?' if repeatable == 0 => return None,
            '?' => {
                repeatable = if repeatable == 1 { 2 } else { 0 };
                pattern.push('?');
                continue;
            }
            '.' | '+' | '^' | '$' | '{' | '}' | '(' | ')' | '|' | '[' | ']' | '\\' => {
                pattern.push('\\');
                pattern.push(ch);
            }
            '*' => {
                pattern.push_str(".*");
                repeatable = 2;
                continue;
            }
            _ => pattern.push(ch),
        }
        repeatable = 1;
    }
    pattern.push('$');
    Some(pattern)
}

/// The snippet as every page gets it. It runs only on a matching host, and there in a
/// function of its own: a page of another site must not find a name that it declared.
fn page_script(snippet: &Snippet) -> Option<String> {
    let pattern = host_pattern(&snippet.host_glob).filter(|_| snippet.enabled)?;
    Some(format!(
        "if (new RegExp({}).test(location.host)) (() => {{\n{}\n}})();",
        js_str(&pattern),
        snippet.code
    ))
}

/// The snippets saved in `data_dir` that are on, as the scripts every page gets.
pub fn page_scripts(data_dir: &Path) -> Vec<String> {
    let snippets = load_snippets(data_dir);
    snippets.iter().filter_map(page_script).collect()
}

/// The list changed: from their next document on the pages run what is on it now.
async fn apply(ctx: &ToolContext) {
    let scripts = page_scripts(&ctx.data_dir);
    if let Err(error) = ctx.browser.set_page_scripts(scripts).await {
        eprintln!("[inject] the pages did not get the snippets: {error}");
    }
}

const NOTHING: &str = "Nothing was saved or turned on.";

/// Ask the user before a snippet of an agent runs in their own tabs while they have rules in
/// the Scope editor. Nobody can tell what it sends there from what the page or the user does,
/// so the rules do not hold for it. Without rules there is nothing to ask about.
async fn ask_for_own_tabs(ctx: &ToolContext, snippet: &Snippet) -> Result<(), String> {
    // One that is off, or whose glob matches nothing, runs nowhere.
    if get_rules() == ScopeRules::default() || page_script(snippet).is_none() {
        return Ok(());
    }
    let hosts = &snippet.host_glob;
    let of_a_host = |byte: u8| byte.is_ascii_alphanumeric() || b"-._:[]*?".contains(&byte);
    if hosts.is_empty() || hosts.len() > SITE_LIMIT || !hosts.bytes().all(of_a_host) {
        return Err(format!(
            "The user has scope rules and is asked about the hosts of a snippet: name them in at most {SITE_LIMIT} characters of a host name, * and ?. {NOTHING}"
        ));
    }
    // The user says yes to these hosts only.
    if !check_parses(ctx, &snippet.code).await? {
        return Err(format!(
            "The user has scope rules and is asked about a snippet once a page has read its code, and no page answered. {NOTHING} Open a page and try again."
        ));
    }
    let state = ctx.state::<InjectState>();
    if lock(&state.denied).is_some_and(|at| at.elapsed() < DENY_HOLD) {
        return Err(format!(
            "The user said no to a snippet less than 5 minutes ago and was not asked again. {NOTHING}"
        ));
    }
    let tab = approval_tab(&ctx.browser.tabs().await?)
        .ok_or_else(|| format!("No visible tab can show the user the question. {NOTHING}"))?;
    let detail = ApprovalDetail::PageScript {
        hosts: hosts.clone(),
    };
    let answer = ctx
        .browser
        .request_user_approval(tab, detail, APPROVAL_TIMEOUT);
    match answer.await? {
        Approval::Allowed => Ok(()),
        Approval::Denied => {
            *lock(&state.denied) = Some(Instant::now());
            Err(format!(
                "The user did not allow the snippet to run in their own tabs on {hosts}, where their scope rules do not hold for it. {NOTHING} Do not ask again for this task."
            ))
        }
        Approval::TimedOut => Err(format!(
            "The user did not answer in 2 minutes whether the snippet may run in their own tabs on {hosts}. {NOTHING}"
        )),
    }
}

/// How long [`check_parses`] waits for a page. One that hangs may be what the snippet is for.
const PARSE_WAIT: Duration = Duration::from_secs(2);

/// Whether a page took `code` for the body of one function. Every page of every site would
/// report a snippet that does not parse, and one that ends its function and goes on behind it
/// (`})(); x(); (() => {`) would run past the look at the host. In a list no statement ends.
async fn check_parses(ctx: &ToolContext, code: &str) -> Result<bool, String> {
    let script = format!("void [() => {{\n{code}\n}}]");
    match tokio::time::timeout(PARSE_WAIT, ctx.browser.evaluate(&script)).await {
        Ok(Err(error)) if error == "CompilationFailure" => Err(format!(
            "the code is not valid JavaScript for the body of one function. {NOTHING}"
        )),
        answer => Ok(matches!(answer, Ok(Ok(_)))),
    }
}

tool!(
    InjectAdd,
    ToolDef::new(
        "inject_add",
        "Add a persistent JavaScript snippet that will be injected on every page load for matching hosts. Optionally registers immediately on the current page. While the user has rules in the Scope editor they are asked first, for what the snippet sends in their own tabs is not held by the rules.",
        schema(
            json!({
                "name": { "type": "string", "description": "Human-readable name for this snippet" },
                "hostGlob": {
                    "type": "string",
                    "description": "Host glob pattern, e.g. \"*.example.com\" or \"api.example.com\""
                },
                "code": { "type": "string", "description": "JavaScript code to inject" },
                "enabled": {
                    "description": "Whether to enable immediately (default true)",
                    "type": "boolean"
                }
            }),
            &["name", "hostGlob", "code"]
        )
    ),
    |ctx, args| {
        let snippet = Snippet {
            id: Uuid::new_v4().to_string(),
            name: args.str("name").to_owned(),
            host_glob: args.str("hostGlob").to_owned(),
            code: args.str("code").to_owned(),
            enabled: args.opt_bool("enabled").unwrap_or(true),
        };
        // Without a page that answers it is saved as it is.
        check_parses(ctx, &snippet.code).await?;
        ask_for_own_tabs(ctx, &snippet).await?;
        // Only here: in an unreadable list there is no snippet to remove or to toggle.
        let aside = change_snippets(ctx, |snippets| {
            snippets.push(snippet.clone());
            Ok(())
        })?;

        apply(ctx).await;

        let mut added = json!({
            "id": snippet.id,
            "name": snippet.name,
            "hostGlob": snippet.host_glob,
            "enabled": snippet.enabled,
            "note": "Runs before the scripts of the page, from the next load on: in every tab, on matching hosts, also after a restart. It is in a function of its own: keep on window what you want to read later.",
        });
        if let Some(name) = aside {
            added["warning"] = json!(format!(
                "{SNIPPETS_FILE} could not be read. It is now {name} in the same folder and a new list was started: what was in the old one is only in {name}. Tell the user."
            ));
        }
        Ok(pretty(&added))
    }
);

tool!(
    InjectList,
    ToolDef::new(
        "inject_list",
        "List all saved injection snippets.",
        no_args()
    ),
    |ctx, _args| {
        let snippets = load_snippets(&ctx.data_dir);
        Ok(pretty(&Value::Array(
            snippets
                .iter()
                .map(|snippet| {
                    json!({
                        "id": snippet.id,
                        "name": snippet.name,
                        "hostGlob": snippet.host_glob,
                        "enabled": snippet.enabled,
                    })
                })
                .chain(unread(ctx))
                .collect(),
        )))
    }
);

tool!(
    InjectRemove,
    ToolDef::new(
        "inject_remove",
        "Remove an injection snippet by ID.",
        schema(
            json!({ "id": { "type": "string", "description": "Snippet ID from inject_list" } }),
            &["id"]
        )
    ),
    |ctx, args| {
        let id = args.str("id");
        change_snippets(ctx, |snippets| {
            let index = snippets
                .iter()
                .position(|snippet| snippet.id == id)
                .ok_or_else(|| format!("unknown snippet id: {id}"))?;
            snippets.remove(index);
            Ok(())
        })?;

        apply(ctx).await;

        Ok(format!("snippet {id} removed"))
    }
);

tool!(
    InjectToggle,
    ToolDef::new(
        "inject_toggle",
        "Enable or disable an injection snippet. While the user has rules in the Scope editor they are asked before one is enabled, for what the snippet sends in their own tabs is not held by the rules.",
        schema(
            json!({
                "id": { "type": "string", "description": "Snippet ID from inject_list" },
                "enabled": { "type": "boolean", "description": "New enabled state" }
            }),
            &["id", "enabled"]
        )
    ),
    |ctx, args| {
        let (id, enabled) = (args.str("id"), args.opt_bool("enabled").unwrap_or(false));
        let saved = load_snippets(&ctx.data_dir);
        // One that is on runs already.
        if let Some(off) = saved.iter().find(|saved| saved.id == id && !saved.enabled) {
            let turned = Snippet {
                enabled,
                ..off.clone()
            };
            ask_for_own_tabs(ctx, &turned).await?;
        }
        change_snippets(ctx, |snippets| {
            let snippet = snippets
                .iter_mut()
                .find(|snippet| snippet.id == id)
                .ok_or_else(|| format!("unknown snippet id: {id}"))?;
            snippet.enabled = enabled;
            Ok(())
        })?;
        apply(ctx).await;
        let state = if enabled { "enabled" } else { "disabled" };
        Ok(format!("snippet {id} {state}"))
    }
);

tool!(
    InjectRunNow,
    ToolDef::new(
        "inject_run_now",
        "Run a one-shot JavaScript snippet in the current page immediately (not persisted).",
        schema(
            json!({ "code": { "type": "string", "description": "JavaScript code to run now" } }),
            &["code"]
        )
    ),
    |ctx, args| {
        Ok(match ctx.browser.evaluate(args.str("code")).await? {
            Value::Null => "undefined".to_owned(),
            value => value.to_string(),
        })
    }
);

#[cfg(test)]
mod tests {
    use std::fs;

    use regex::Regex;
    use serde_json::json;

    use super::*;
    use crate::test_support::{FakeBrowser, call, context, invalid};

    /// What `new RegExp(host_pattern(glob)).test(host)` answers in a page: there `.` stands
    /// for no line break of any kind.
    fn host_matches(glob: &str, host: &str) -> bool {
        host_pattern(glob).is_some_and(|pattern| {
            let pattern = pattern.replace(".*", r"[^\n\r\u2028\u2029]*");
            Regex::new(&pattern).unwrap().is_match(host)
        })
    }

    /// What the pages were given last.
    fn given(browser: &FakeBrowser) -> Vec<String> {
        let calls = browser.calls();
        let mut last = calls.iter().rev();
        let last = last.find_map(|call| call.strip_prefix("set_page_scripts:"));
        serde_json::from_str(last.expect("the pages were given scripts")).unwrap()
    }

    fn seed(ctx: &ToolContext, snippets: &str) {
        fs::create_dir_all(&ctx.data_dir).unwrap();
        fs::write(snippets_path(ctx), snippets).unwrap();
    }

    fn saved(ctx: &ToolContext) -> String {
        fs::read_to_string(snippets_path(ctx)).unwrap()
    }

    fn cleanup(ctx: &ToolContext) {
        let _ = fs::remove_dir_all(&ctx.data_dir);
    }

    const THREE: &str = r#"[
        {"id":"a","name":"on","hostGlob":"*.example.com","code":"A()","enabled":true},
        {"id":"b","name":"off","hostGlob":"*.example.com","code":"B()","enabled":false},
        {"id":"c","name":"elsewhere","hostGlob":"other.test","code":"C()","enabled":true}
    ]"#;

    #[test]
    fn host_glob_treats_only_asterisk_as_wildcard() {
        assert!(host_matches("*.example.com", "api.example.com"));
        assert!(host_matches("*.example.com", "a.b.example.com"));
        assert!(!host_matches("*.example.com", "example.com"));
        // The dot is literal, and the match covers the whole host.
        assert!(!host_matches("api.example.com", "apiXexample.com"));
        assert!(!host_matches("example.com", "example.com.evil.test"));
        assert!(!host_matches("example.com", "notexample.com"));
        assert!(host_matches("api.example.com", "api.example.com"));
        assert!(host_matches("*", ""));
        assert!(host_matches("*", "localhost:8777"));
        assert!(host_matches("localhost:*", "localhost:8777"));
        assert!(host_matches("a+b(c)[d]{1}|^$\\", "a+b(c)[d]{1}|^$\\"));
        assert!(!host_matches("Example.com", "example.com"));
    }

    #[test]
    fn glob_question_mark_makes_previous_char_optional_like_typescript() {
        // `?` was not escaped there, so it stayed a regex quantifier.
        assert!(host_matches("ab?.test", "a.test"));
        assert!(host_matches("ab?.test", "ab.test"));
        assert!(!host_matches("ab?.test", "ab?.test"));
    }

    #[test]
    fn glob_gives_same_answers_as_typescript_run_in_node() {
        // Answers of the TypeScript `hostMatches` under node; `None` is where it threw
        // "Nothing to repeat", which matches nothing here.
        for (glob, host, expected) in [
            ("?", "", None),
            ("?a", "a", None),
            ("a??", "a", Some(true)),
            ("a???", "a", None),
            ("*?", "abc", Some(true)),
            ("*??", "abc", None),
            ("a*?b", "ab", Some(true)),
            ("*?*", "x", Some(true)),
            ("??", "", None),
            ("a?*", "", Some(true)),
            ("a-b", "a-b", Some(true)),
            ("a b", "a b", Some(true)),
            ("a#b", "a#b", Some(true)),
            ("a&&b", "a&&b", Some(true)),
            ("a~~b", "a~~b", Some(true)),
            ("a--b", "a--b", Some(true)),
            ("<a>", "<a>", Some(true)),
            ("a!b=c", "a!b=c", Some(true)),
            ("a\"b", "a\"b", Some(true)),
            ("a@b%c", "a@b%c", Some(true)),
            ("a`b;c", "a`b;c", Some(true)),
            ("\t", "\t", Some(true)),
            ("é*", "éx", Some(true)),
            // `*` does not cross a line break, and `$` is the very end.
            ("*", "a\nb", Some(false)),
            ("*", "a\u{2028}b", Some(false)),
            ("a", "a\n", Some(false)),
        ] {
            assert_eq!(
                host_matches(glob, host),
                expected.unwrap_or(false),
                "{glob:?} {host:?}"
            );
        }
    }

    // It was given to the tab in front alone, and only when the host of that page matched.
    #[tokio::test]
    async fn a_new_snippet_goes_to_every_page_and_looks_at_the_host_there() {
        let (browser, ctx) = context(FakeBrowser::default());
        let args = json!({ "name": "hook", "hostGlob": "*.example.com", "code": "window.x = 1" });
        let text = call(&InjectAdd, &ctx, args).await.unwrap();
        let answer: Value = serde_json::from_str(&text).unwrap();
        let id = answer["id"].as_str().unwrap().to_owned();
        // crypto.randomUUID(): a lowercase version 4 UUID.
        assert_eq!(
            Uuid::parse_str(&id).map(|uuid| uuid.get_version_num()),
            Ok(4)
        );
        assert_eq!(id, id.to_lowercase());
        assert_eq!(answer["name"], "hook");
        assert_eq!(answer["hostGlob"], "*.example.com");
        assert_eq!(answer["enabled"], true);
        assert!(answer["note"].as_str().unwrap().contains("next load"));
        assert_eq!(
            saved(&ctx),
            format!(
                "[\n  {{\n    \"id\": \"{id}\",\n    \"name\": \"hook\",\n    \"hostGlob\": \"*.example.com\",\n    \"code\": \"window.x = 1\",\n    \"enabled\": true\n  }}\n]"
            )
        );
        let script = r#"if (new RegExp("^.*\\.example\\.com$").test(location.host)) (() => {
window.x = 1
})();"#;
        assert_eq!(given(&browser), [script]);
        // The next start of the app gives the pages the same.
        assert_eq!(page_scripts(&ctx.data_dir), [script]);

        assert_eq!(
            call(&InjectRemove, &ctx, json!({ "id": id })).await,
            Ok(format!("snippet {id} removed"))
        );
        assert!(given(&browser).is_empty());
        assert_eq!(saved(&ctx), "[]");
        cleanup(&ctx);
    }

    // `inject_toggle` changed the file and nothing else.
    #[tokio::test]
    async fn a_snippet_that_is_off_is_saved_and_reaches_the_pages_when_it_is_turned_on() {
        let (browser, ctx) = context(FakeBrowser::default());
        let args = json!({ "name": "n", "hostGlob": "a.test", "code": "c", "enabled": false });
        let text = call(&InjectAdd, &ctx, args).await.unwrap();
        let answer: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(answer["enabled"], false);
        assert_eq!(load_snippets(&ctx.data_dir).len(), 1);
        assert!(given(&browser).is_empty());

        for (enabled, count) in [(true, 1), (false, 0)] {
            let args = json!({ "id": answer["id"], "enabled": enabled });
            call(&InjectToggle, &ctx, args).await.unwrap();
            assert_eq!(given(&browser).len(), count);
        }
        cleanup(&ctx);
    }

    // `new RegExp` throws at such a glob, in every page.
    #[test]
    fn a_snippet_with_a_glob_that_matches_nothing_reaches_no_page() {
        let snippet = |glob: &str| Snippet {
            host_glob: glob.to_owned(),
            enabled: true,
            ..Snippet::default()
        };
        assert_eq!(page_script(&snippet("?.test")), None);
        assert!(page_script(&snippet("a?.test")).is_some());
    }

    #[tokio::test]
    async fn a_snippet_that_does_not_parse_is_refused_and_not_saved() {
        let answers = [Err("CompilationFailure".to_owned())];
        let (browser, ctx) = context(FakeBrowser::answering(answers));
        let args = json!({ "name": "n", "hostGlob": "*", "code": "let = ;" });
        let refused = call(&InjectAdd, &ctx, args).await.unwrap_err();
        assert!(refused.contains("not valid JavaScript"), "{refused}");
        assert_eq!(browser.calls(), ["evaluate:void [() => {\nlet = ;\n}]"]);
        assert!(!snippets_path(&ctx).exists());

        // No page answers: that says nothing about the snippet.
        let answers = [Err("the tab is closed".to_owned())];
        let (_, ctx) = context(FakeBrowser::answering(answers));
        let args = json!({ "name": "n", "hostGlob": "*", "code": "c" });
        assert!(call(&InjectAdd, &ctx, args).await.is_ok());
        cleanup(&ctx);
    }

    #[tokio::test]
    async fn snippet_is_saved_even_when_the_pages_do_not_get_it() {
        let (_, ctx) = context(FakeBrowser {
            fail_init_scripts: true,
            ..FakeBrowser::default()
        });
        let args = json!({ "name": "n", "hostGlob": "*", "code": "c" });
        assert!(call(&InjectAdd, &ctx, args).await.is_ok());
        assert_eq!(load_snippets(&ctx.data_dir).len(), 1);
        cleanup(&ctx);
    }

    #[tokio::test]
    async fn rejects_invalid_arguments_when_adding_snippet() {
        let (_, ctx) = context(FakeBrowser::default());
        for (args, key, expected, received) in [
            (
                json!({ "hostGlob": "*", "code": "c" }),
                "name",
                "string",
                "undefined",
            ),
            (
                json!({ "name": "n", "code": "c" }),
                "hostGlob",
                "string",
                "undefined",
            ),
            (
                json!({ "name": "n", "hostGlob": "*" }),
                "code",
                "string",
                "undefined",
            ),
            (
                json!({ "name": "n", "hostGlob": "*", "code": "c", "enabled": "yes" }),
                "enabled",
                "boolean",
                "string",
            ),
        ] {
            assert_eq!(
                call(&InjectAdd, &ctx, args).await,
                invalid("inject_add", key, expected, received)
            );
        }
        // Nothing was written for a rejected call.
        assert!(!snippets_path(&ctx).exists());
    }

    #[tokio::test]
    async fn list_returns_snippets_without_code() {
        let (_, ctx) = context(FakeBrowser::default());
        assert_eq!(
            call(&InjectList, &ctx, json!({})).await,
            Ok("[]".to_owned())
        );

        seed(&ctx, THREE);
        let text = call(&InjectList, &ctx, json!({})).await.unwrap();
        assert!(text.starts_with(
            "[\n  {\n    \"id\": \"a\",\n    \"name\": \"on\",\n    \"hostGlob\": \"*.example.com\",\n    \"enabled\": true\n  },"
        ));
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            json!([
                { "id": "a", "name": "on", "hostGlob": "*.example.com", "enabled": true },
                { "id": "b", "name": "off", "hostGlob": "*.example.com", "enabled": false },
                { "id": "c", "name": "elsewhere", "hostGlob": "other.test", "enabled": true }
            ])
        );
        cleanup(&ctx);
    }

    #[tokio::test]
    async fn broken_snippet_file_counts_as_empty_list() {
        let (_, ctx) = context(FakeBrowser::default());
        for broken in ["{not json", "{}", "5"] {
            seed(&ctx, broken);
            assert_eq!(
                call(&InjectList, &ctx, json!({})).await,
                Ok("[]".to_owned())
            );
        }
        // An entry with fields missing still loads; what is missing is empty or false.
        seed(&ctx, r#"[{"id":"x","code":"c"}]"#);
        assert_eq!(
            load_snippets(&ctx.data_dir),
            [Snippet {
                id: "x".to_owned(),
                code: "c".to_owned(),
                ..Snippet::default()
            }]
        );
        cleanup(&ctx);
    }

    /// One such entry once turned every other snippet off, and the next save began a new list.
    #[tokio::test]
    async fn a_snippet_that_cannot_be_read_is_listed_and_stays_through_every_change() {
        let (_, ctx) = context(FakeBrowser::default());
        let newer = json!({ "id": 7, "name": "newer", "hosts": ["a.test"] });
        let on = json!({ "id": "a", "name": "on", "hostGlob": "*", "code": "c", "enabled": true, "world": "page" });
        let off =
            json!({ "id": "b", "name": "off", "hostGlob": "*", "code": "c", "enabled": true });
        seed(&ctx, &json!([newer, on, off]).to_string());
        let listed = call(&InjectList, &ctx, json!({})).await.unwrap();
        let listed: Value = serde_json::from_str(&listed).unwrap();
        assert_eq!(listed.as_array().map(Vec::len), Some(3));
        assert_eq!(listed[2]["name"], "newer");
        assert!(listed[2]["unreadable"].is_string());

        let args = json!({ "name": "n", "hostGlob": "*", "code": "c", "enabled": false });
        let added = call(&InjectAdd, &ctx, args).await.unwrap();
        assert!(!added.contains("warning"), "{added}");
        let id = serde_json::from_str::<Value>(&added).unwrap()["id"].take();
        let turned_off = json!({ "id": "b", "enabled": false });
        call(&InjectToggle, &ctx, turned_off).await.unwrap();
        call(&InjectRemove, &ctx, json!({ "id": id }))
            .await
            .unwrap();
        let mut expected = json!([newer, on, off]);
        expected[2]["enabled"] = json!(false);
        assert_eq!(
            serde_json::from_str::<Value>(&saved(&ctx)).unwrap(),
            expected
        );
        cleanup(&ctx);
    }

    // The next save once wrote over every snippet of a file with one broken line.
    #[tokio::test]
    async fn a_broken_snippet_file_gets_another_name_before_the_first_save() {
        const BROKEN: &str = r#"[{"id":"x","code":"c"}"#;
        let (_, ctx) = context(FakeBrowser::default());
        seed(&ctx, BROKEN);
        assert!(load_snippets(&ctx.data_dir).is_empty());
        let unknown = call(&InjectRemove, &ctx, json!({ "id": "x" })).await;
        assert_eq!(unknown, Err("unknown snippet id: x".to_owned()));
        assert_eq!(saved(&ctx), BROKEN);

        let snippet = json!({ "name": "n", "hostGlob": "*", "code": "c" });
        let told = call(&InjectAdd, &ctx, snippet.clone()).await.unwrap();
        let entries = fs::read_dir(&ctx.data_dir).unwrap();
        let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<String> = names.collect();
        names.sort();
        let [store, aside] = names.as_slice() else {
            panic!("{names:?}");
        };
        assert_eq!(store, SNIPPETS_FILE);
        assert!(aside.starts_with("injected-snippets.json.broken-"));
        assert_eq!(
            fs::read_to_string(ctx.data_dir.join(aside)).unwrap(),
            BROKEN
        );
        let warning = serde_json::from_str::<Value>(&told).unwrap()["warning"].clone();
        assert!(warning.as_str().unwrap().contains(aside), "{told}");
        assert_eq!(load_snippets(&ctx.data_dir).len(), 1);

        let told = call(&InjectAdd, &ctx, snippet).await.unwrap();
        assert!(!told.contains("warning"), "{told}");
        cleanup(&ctx);
    }

    // A crash in the middle of a write once left half a file.
    #[tokio::test]
    async fn a_save_puts_a_whole_new_file_in_the_place_of_the_old_one() {
        let (_, ctx) = context(FakeBrowser::default());
        seed(&ctx, THREE);
        let old = ctx.data_dir.join("the old file");
        fs::hard_link(snippets_path(&ctx), &old).unwrap();
        let removed = call(&InjectRemove, &ctx, json!({ "id": "b" })).await;
        assert!(removed.is_ok());
        assert_eq!(load_snippets(&ctx.data_dir).len(), 2);
        assert_eq!(fs::read_to_string(&old).unwrap(), THREE);
        cleanup(&ctx);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_snippet_change_that_cannot_be_written_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let (_, ctx) = context(FakeBrowser::default());
        seed(&ctx, THREE);
        let before = saved(&ctx);
        let writable =
            |mode| fs::set_permissions(&ctx.data_dir, fs::Permissions::from_mode(mode)).unwrap();
        writable(0o500);
        let refused = call(&InjectRemove, &ctx, json!({ "id": "a" })).await;
        writable(0o700);
        assert!(
            refused
                .unwrap_err()
                .contains("cannot write injected-snippets.json")
        );
        assert_eq!(saved(&ctx), before);
        cleanup(&ctx);
    }

    #[tokio::test]
    async fn removes_snippet_and_reports_unknown_id_as_error() {
        let (browser, ctx) = context(FakeBrowser::default());
        seed(&ctx, THREE);
        assert_eq!(
            call(&InjectRemove, &ctx, json!({ "id": "b" })).await,
            Ok("snippet b removed".to_owned())
        );
        let left: Vec<String> = load_snippets(&ctx.data_dir)
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(left, ["a", "c"]);
        // The others stay in the pages: "a", and "c" for its own host.
        assert_eq!(given(&browser).len(), 2);

        let before = saved(&ctx);
        assert_eq!(
            call(&InjectRemove, &ctx, json!({ "id": "b" })).await,
            Err("unknown snippet id: b".to_owned())
        );
        assert_eq!(saved(&ctx), before);
        assert_eq!(
            call(&InjectRemove, &ctx, json!({})).await,
            invalid("inject_remove", "id", "string", "undefined")
        );
        cleanup(&ctx);
    }

    #[tokio::test]
    async fn enables_and_disables_snippet() {
        let (browser, ctx) = context(FakeBrowser::default());
        seed(&ctx, THREE);
        assert_eq!(
            call(&InjectToggle, &ctx, json!({ "id": "b", "enabled": true })).await,
            Ok("snippet b enabled".to_owned())
        );
        assert_eq!(
            call(&InjectToggle, &ctx, json!({ "id": "a", "enabled": false })).await,
            Ok("snippet a disabled".to_owned())
        );
        let enabled: Vec<bool> = load_snippets(&ctx.data_dir)
            .into_iter()
            .map(|s| s.enabled)
            .collect();
        assert_eq!(enabled, [false, true, true]);
        let given = given(&browser);
        assert!(given[0].contains("\nB()\n") && given[1].contains("\nC()\n"));
        assert_eq!(given.len(), 2);

        assert_eq!(
            call(&InjectToggle, &ctx, json!({ "id": "zz", "enabled": true })).await,
            Err("unknown snippet id: zz".to_owned())
        );
        assert_eq!(
            call(&InjectToggle, &ctx, json!({ "id": "a" })).await,
            invalid("inject_toggle", "enabled", "boolean", "undefined")
        );
        cleanup(&ctx);
    }

    #[tokio::test]
    async fn runs_code_now_and_returns_value_as_json() {
        let (browser, ctx) = context(FakeBrowser::answering([
            Ok(json!({ "a": [1, "x"] })),
            Ok(json!("text")),
            Ok(json!(false)),
            Ok(Value::Null),
            Err("ReferenceError: nope is not defined".to_owned()),
        ]));
        let run = |code: &'static str| call(&InjectRunNow, &ctx, json!({ "code": code }));
        assert_eq!(run("f()").await, Ok("{\"a\":[1,\"x\"]}".to_owned()));
        assert_eq!(run("g()").await, Ok("\"text\"".to_owned()));
        // Only null and undefined print as "undefined"; false is a value.
        assert_eq!(run("h()").await, Ok("false".to_owned()));
        assert_eq!(run("void 0").await, Ok("undefined".to_owned()));
        assert_eq!(
            run("nope").await,
            Err("ReferenceError: nope is not defined".to_owned())
        );
        assert_eq!(browser.calls()[0], "evaluate:f()");
        assert_eq!(
            call(&InjectRunNow, &ctx, json!({ "code": 1 })).await,
            invalid("inject_run_now", "code", "string", "number")
        );
    }
}
