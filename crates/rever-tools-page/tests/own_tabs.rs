//! A saved snippet runs in the user's own tabs, where the rules of the Scope editor do not hold
//! for it. In a process of its own: those rules are one list for the whole process.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rever_scope::scope_rules::{ScopeRules, clear_rules, set_rules};
use rever_tools_api::handoff::{Approval, ApprovalDetail};
use rever_tools_api::tool::{BoxFuture, Browser, TabInfo, ToolContext, ToolRegistry};
use rever_tools_api::utils::Content;
use rever_tools_page::inject::page_scripts;
use serde_json::{Value, json};

/// The user, looking at tab 4, who gives one answer to every question.
struct User {
    answer: Approval,
    asked: Mutex<Vec<String>>,
    /// What the page in front says to every script.
    page: Result<Value, String>,
}

impl Browser for User {
    fn evaluate<'a>(&'a self, _script: &'a str) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async { self.page.clone() })
    }

    fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
        let tab = TabInfo {
            number: 4,
            active: true,
            ..TabInfo::default()
        };
        Box::pin(async { Ok(vec![tab]) })
    }

    fn set_page_scripts(&self, _sources: Vec<String>) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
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

/// An agent beside a user who answers so, on one data folder.
struct Agent {
    user: Arc<User>,
    ctx: ToolContext,
    tools: ToolRegistry,
}

impl Agent {
    fn beside(answer: Approval, folder: &Path) -> Self {
        Self::on_a_page(answer, folder, Ok(Value::Null))
    }

    fn on_a_page(answer: Approval, folder: &Path, page: Result<Value, String>) -> Self {
        let user = Arc::new(User {
            page,
            answer,
            asked: Mutex::default(),
        });
        let mut tools = ToolRegistry::default();
        rever_tools_page::register(&mut tools);
        let ctx = ToolContext::new(Arc::default(), user.clone(), folder.to_owned());
        Self { user, ctx, tools }
    }

    async fn call(&self, tool: &str, args: Value) -> Result<String, String> {
        let result = self.tools.find(tool).unwrap().call(&self.ctx, args).await;
        let Content::Text { text } = result.content.into_iter().next().unwrap();
        if result.is_error { Err(text) } else { Ok(text) }
    }

    async fn add(&self, hosts: &str, enabled: bool) -> Result<String, String> {
        let args = json!({ "name": "n", "hostGlob": hosts, "code": "x()", "enabled": enabled });
        let added: Value = serde_json::from_str(&self.call("inject_add", args).await?).unwrap();
        Ok(added["id"].as_str().unwrap().to_owned())
    }

    async fn toggle(&self, id: &str, enabled: bool) -> Result<String, String> {
        let args = json!({ "id": id, "enabled": enabled });
        self.call("inject_toggle", args).await
    }

    /// How many snippets the pages run, and what the user was asked since the last look.
    fn look(&self) -> (usize, Vec<String>) {
        let asked = std::mem::take(&mut *self.user.asked.lock().unwrap());
        (page_scripts(&self.ctx.data_dir).len(), asked)
    }
}

#[tokio::test]
async fn with_scope_rules_a_snippet_runs_in_the_users_tabs_only_after_their_yes() {
    let folder = std::env::temp_dir().join(format!("rever-own-tabs-{}", std::process::id()));
    let question = |hosts: &str| vec![format!("t4 PageScript {{ hosts: {hosts:?} }}")];
    let none = Vec::<String>::new();

    // Without rules nothing is asked.
    let agent = Agent::beside(Approval::Denied, &folder);
    let before = agent.add("*", true).await.unwrap();
    assert_eq!(agent.look(), (1, none.clone()));

    set_rules(ScopeRules {
        include: Vec::new(),
        exclude: vec!["shop.test/logout*".to_owned()],
    });
    // What was saved before stays, also when it is turned on once more.
    assert!(agent.toggle(&before, true).await.is_ok());
    assert_eq!(agent.look(), (1, none.clone()));

    // A no, and right after it nobody is asked again.
    let refused = agent.add("*.shop.test", true).await.unwrap_err();
    assert!(refused.contains("did not allow"), "{refused}");
    assert_eq!(agent.look(), (1, question("*.shop.test")));
    let refused = agent.add("shop.test", true).await.unwrap_err();
    assert!(refused.contains("less than 5 minutes ago"), "{refused}");
    // One that is off runs nowhere. Turning it on is what the no was about.
    let off = agent.add("shop.test", false).await.unwrap();
    assert!(agent.toggle(&off, true).await.is_err());
    assert_eq!(agent.look(), (1, none.clone()));

    // No answer is a no.
    let agent = Agent::beside(Approval::TimedOut, &folder);
    assert!(agent.add("shop.test:8443", true).await.is_err());
    assert_eq!(agent.look(), (1, question("shop.test:8443")));
    let refused = agent.toggle(&off, true).await.unwrap_err();
    assert!(refused.contains("did not answer"), "{refused}");
    assert_eq!(agent.look(), (1, question("shop.test")));

    let agent = Agent::beside(Approval::Allowed, &folder);
    assert!(agent.toggle(&off, true).await.is_ok());
    assert_eq!(agent.look(), (2, question("shop.test")));
    assert!(agent.toggle(&off, false).await.is_ok());
    assert_eq!(agent.look(), (1, none.clone()));
    assert!(agent.add("*", true).await.is_ok());
    assert_eq!(agent.look(), (2, question("*")));
    // The user would read a sentence of the agent, or half of the hosts.
    for hosts in ["", "a.test, where your scope holds", &"a".repeat(59)] {
        let refused = agent.add(hosts, true).await.unwrap_err();
        assert!(refused.contains("at most 58"), "{refused}");
    }
    assert_eq!(agent.look(), (2, none.clone()));
    // Its hosts are only a promise when the code ends its function, and nobody read this one.
    for page in ["CompilationFailure", "the tab is closed"] {
        let agent = Agent::on_a_page(Approval::Allowed, &folder, Err(page.to_owned()));
        assert!(agent.add("shop.test", true).await.is_err());
        assert!(agent.toggle(&off, true).await.is_err());
        assert_eq!(agent.look(), (2, none.clone()), "{page}");
    }

    clear_rules();
    let _ = std::fs::remove_dir_all(folder);
}
