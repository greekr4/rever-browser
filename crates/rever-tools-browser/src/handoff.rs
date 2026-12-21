//! `browser_hand_off` and `browser_wait_for_user`: give a tab to the user for a step
//! only they may do (a sign in, a CAPTCHA, a code), then wait until they give it back.
//! The agent learns only how the wait ended, never what the user typed or did.

use std::time::Duration;

use rever_tools_api::handoff::UserOutcome;
use rever_tools_api::tool::{TabRef, ToolContext, ToolDef, ToolRegistry};
use serde_json::json;

use crate::{Args, schema, tab_ref_schema};

/// How long `browser_wait_for_user` waits when not told.
const DEFAULT_WAIT_MS: u64 = 120_000;
/// Below the control client's 600 second limit, so the answer still arrives.
const MAX_WAIT_MS: u64 = 540_000;

pub fn register(registry: &mut ToolRegistry) {
    registry.register(BrowserHandOff);
    registry.register(BrowserWaitForUser);
}

/// How long a wait lasts. The schema's maximum is not checked before the call.
fn wait_ms(asked: Option<f64>) -> u64 {
    asked
        .map_or(DEFAULT_WAIT_MS, |ms| ms as u64)
        .min(MAX_WAIT_MS)
}

/// The number of the tab the required `tab` argument names.
async fn tab_number(ctx: &ToolContext, args: &Args) -> Result<u32, String> {
    let tab = TabRef::parse(args.0.get("tab"))?.ok_or("tab is required, like t3")?;
    let tabs = ctx.browser.tabs().await?;
    Ok(tabs[tab.index_in(&tabs)?].number)
}

tool!(
    BrowserHandOff,
    ToolDef::new(
        "browser_hand_off",
        "Give a tab to the user for a step only they may do: a sign in without credentials the user gave you, a CAPTCHA, a 2FA or one-time code, or a permission prompt. A pill on that tab shows your reason with Continue and Stop. Nothing comes to the front. Returns at once. Then end your turn and tell the user what to do in that tab. Never type a password yourself. When the user says they are done, call browser_wait_for_user. Until the user gives the tab back, every drive tool on it is refused.",
        schema(
            json!({
                "tab": tab_ref_schema("The tab to give to the user, as an id like t3 or an index"),
                "reason": {
                    "type": "string",
                    "description": "What the user should do, in one short sentence: Sign in to your bank. Shown as plain text, cut to 80 characters.",
                },
            }),
            &["tab", "reason"]
        )
    ),
    |ctx, args| {
        let number = tab_number(ctx, args).await?;
        ctx.browser
            .hand_off(number, args.str("reason").to_owned())
            .await?;
        Ok(format!(
            "Handed t{number} to the user. End your turn now and tell the user what to do in that tab, \
             then to press Continue on the pill. When they say they are done, call \
             browser_wait_for_user {{ tab: \"t{number}\" }}."
        ))
    }
);

tool!(
    BrowserWaitForUser,
    ToolDef::new(
        "browser_wait_for_user",
        "Wait until the user gives back a tab you handed off with browser_hand_off, or took over. Returns how the wait ended: done (the user pressed Continue), closed (the tab closed), stopped (the user pressed Stop: end your work on that site and your turn), timeout (call it again later) or not handed off (you never handed this tab off). You learn nothing about what the user did, and the requests the tab sent while the user had it stay hidden from you.",
        schema(
            json!({
                "tab": tab_ref_schema("The tab you handed off, as an id like t3 or an index"),
                "timeoutMs": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_WAIT_MS,
                    "description": "How long to wait in milliseconds (default 120000)",
                },
            }),
            &["tab"]
        )
    ),
    |ctx, args| {
        let outcome = match tab_number(ctx, args).await {
            Ok(number) => {
                let wait_ms = wait_ms(args.opt_number("timeoutMs"));
                let waited = tokio::time::timeout(
                    Duration::from_millis(wait_ms),
                    ctx.browser.wait_for_user(number),
                );
                match waited.await {
                    Ok(outcome) => outcome?,
                    Err(_) => UserOutcome::Timeout,
                }
            }
            // A tab that is gone by its id closed while the agent waited to ask.
            Err(error) if error.starts_with("no open tab") => UserOutcome::Closed,
            Err(error) => return Err(error),
        };
        Ok(match outcome {
            UserOutcome::Done => {
                "done. The user gave the tab back. Take a browser_snapshot before you act: the page may have changed."
            }
            UserOutcome::Closed => "closed. The tab is gone.",
            UserOutcome::Stopped => {
                "stopped. The user stopped the agent in this tab. Leave it alone, tell the user and end your turn."
            }
            UserOutcome::Timeout => {
                "timeout. The user still has the tab. Call browser_wait_for_user again, or end your turn."
            }
            UserOutcome::NotHandedOff => {
                "not handed off. You never handed this tab to the user. Call browser_hand_off first if the user must do a step."
            }
        }
        .to_owned())
    }
);

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rever_tools_api::caller::as_external;
    use rever_tools_api::handoff::{
        Approval, ApprovalDetail, ControlState, handed_off, held_refusal,
    };
    use rever_tools_api::tool::{BoxFuture, Browser, TabInfo, Tool, ToolRegistry};
    use serde_json::json;
    use tokio::sync::oneshot;

    use super::*;
    use crate::test_support::call;

    /// A browser whose tabs carry a control state, with the app's hand-off rule. The
    /// user's buttons are the test's `press_*` calls; no tool can reach them.
    #[derive(Default)]
    struct Handoffs {
        tabs: Mutex<Vec<TabInfo>>,
        waits: Mutex<Vec<(u32, oneshot::Sender<UserOutcome>)>>,
        approvals: Mutex<Vec<(u32, ApprovalDetail, oneshot::Sender<Approval>)>>,
    }

    impl Handoffs {
        fn with_agent_tab(number: u32) -> Arc<Self> {
            let browser = Self::default();
            browser.tabs.lock().unwrap().push(TabInfo {
                number,
                active: true,
                control: Some(ControlState::Agent),
                ..TabInfo::default()
            });
            Arc::new(browser)
        }

        fn state(&self, number: u32) -> Option<ControlState> {
            let tabs = self.tabs.lock().unwrap();
            let tab = tabs.iter().find(|tab| tab.number == number)?;
            tab.control.clone()
        }

        fn set(&self, number: u32, state: ControlState) {
            let mut tabs = self.tabs.lock().unwrap();
            if let Some(tab) = tabs.iter_mut().find(|tab| tab.number == number) {
                tab.control = Some(state);
            }
        }

        fn answer(&self, number: u32, outcome: UserOutcome) {
            let mut waits = self.waits.lock().unwrap();
            for (_, answer) in waits.extract_if(.., |(tab, _)| *tab == number) {
                let _ = answer.send(outcome);
            }
        }

        fn press_continue(&self, number: u32) {
            self.set(number, ControlState::Agent);
            self.answer(number, UserOutcome::Done);
        }

        fn press_stop(&self, number: u32) {
            self.set(number, ControlState::Stopped);
            self.answer(number, UserOutcome::Stopped);
        }

        fn close(&self, number: u32) {
            self.tabs.lock().unwrap().retain(|tab| tab.number != number);
            self.answer(number, UserOutcome::Closed);
        }

        fn press_approval(&self, number: u32, answer: Approval) {
            let mut approvals = self.approvals.lock().unwrap();
            for (_, _, sender) in approvals.extract_if(.., |(tab, ..)| *tab == number) {
                let _ = sender.send(answer);
            }
        }

        fn waiting(&self) -> usize {
            self.waits.lock().unwrap().len()
        }
    }

    impl Browser for Handoffs {
        fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
            Box::pin(async { Ok(self.tabs.lock().unwrap().clone()) })
        }

        fn hand_off(&self, number: u32, reason: String) -> BoxFuture<'_, Result<(), String>> {
            Box::pin(async move {
                let next = handed_off(number, self.state(number).as_ref(), reason)?;
                self.set(number, next);
                Ok(())
            })
        }

        fn wait_for_user(&self, number: u32) -> BoxFuture<'_, Result<UserOutcome, String>> {
            Box::pin(async move {
                match self.state(number) {
                    None if !self.tabs.lock().unwrap().iter().any(|t| t.number == number) => {
                        return Ok(UserOutcome::Closed);
                    }
                    Some(ControlState::Stopped) => return Ok(UserOutcome::Stopped),
                    Some(state) if state.user_has_it() => {}
                    // Given back: the app knows the tab was handed off before.
                    Some(_) => return Ok(UserOutcome::Done),
                    None => return Ok(UserOutcome::NotHandedOff),
                }
                let (sender, answered) = oneshot::channel();
                self.waits.lock().unwrap().push((number, sender));
                answered
                    .await
                    .map_err(|_| "the browser window is closed".to_owned())
            })
        }

        fn request_user_approval(
            &self,
            number: u32,
            detail: ApprovalDetail,
            timeout: Duration,
        ) -> BoxFuture<'_, Result<Approval, String>> {
            Box::pin(async move {
                let (sender, answered) = oneshot::channel();
                self.approvals
                    .lock()
                    .unwrap()
                    .push((number, detail, sender));
                match tokio::time::timeout(timeout, answered).await {
                    Ok(answer) => answer.map_err(|_| "the browser window is closed".to_owned()),
                    Err(_) => {
                        self.approvals
                            .lock()
                            .unwrap()
                            .retain(|(tab, ..)| *tab != number);
                        Ok(Approval::TimedOut)
                    }
                }
            })
        }
    }

    fn context(browser: &Arc<Handoffs>) -> ToolContext {
        ToolContext::new(Arc::default(), browser.clone(), std::env::temp_dir())
    }

    async fn hand_off(ctx: &ToolContext) -> Result<String, String> {
        let args = json!({ "tab": "t3", "reason": "Sign in to the shop" });
        as_external(call(&BrowserHandOff, ctx, args)).await
    }

    /// Wait for t3 in the background, give the wait a moment to register, then let
    /// `act` play the user.
    async fn wait_while(browser: &Arc<Handoffs>, act: impl FnOnce(&Handoffs)) -> String {
        let ctx = context(browser);
        let waiting = tokio::spawn(async move {
            as_external(call(&BrowserWaitForUser, &ctx, json!({ "tab": "t3" }))).await
        });
        while browser.waiting() == 0 {
            tokio::task::yield_now().await;
        }
        act(browser);
        waiting.await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn hand_off_returns_at_once_and_tells_the_agent_to_end_its_turn() {
        let browser = Handoffs::with_agent_tab(3);
        let text = hand_off(&context(&browser)).await.unwrap();
        assert!(text.contains("End your turn"), "{text}");
        assert!(text.contains("browser_wait_for_user"), "{text}");
        assert_eq!(
            browser.state(3),
            Some(ControlState::HandedOff {
                reason: "Sign in to the shop".into()
            })
        );
    }

    #[tokio::test]
    async fn the_wait_ends_done_when_the_user_presses_continue() {
        let browser = Handoffs::with_agent_tab(3);
        hand_off(&context(&browser)).await.unwrap();
        let text = wait_while(&browser, |user| user.press_continue(3)).await;
        assert!(text.starts_with("done."), "{text}");
    }

    #[tokio::test]
    async fn the_wait_ends_closed_when_the_tab_closes() {
        let browser = Handoffs::with_agent_tab(3);
        hand_off(&context(&browser)).await.unwrap();
        let text = wait_while(&browser, |user| user.close(3)).await;
        assert!(text.starts_with("closed."), "{text}");
        // Asked again, a tab that is gone is closed too.
        let again = call(
            &BrowserWaitForUser,
            &context(&browser),
            json!({ "tab": "t3" }),
        )
        .await;
        assert!(again.unwrap().starts_with("closed."));
    }

    #[tokio::test]
    async fn the_wait_ends_stopped_when_the_user_presses_stop() {
        let browser = Handoffs::with_agent_tab(3);
        hand_off(&context(&browser)).await.unwrap();
        let text = wait_while(&browser, |user| user.press_stop(3)).await;
        assert!(text.starts_with("stopped."), "{text}");
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_ends_timeout_and_the_user_keeps_the_tab() {
        let browser = Handoffs::with_agent_tab(3);
        let ctx = context(&browser);
        hand_off(&ctx).await.unwrap();
        let args = json!({ "tab": "t3", "timeoutMs": 5000 });
        let text = as_external(call(&BrowserWaitForUser, &ctx, args)).await;
        assert!(text.unwrap().starts_with("timeout."));
        assert!(browser.state(3).is_some_and(|state| state.user_has_it()));
    }

    #[tokio::test]
    async fn the_wait_returns_done_at_once_when_the_user_already_gave_it_back() {
        let browser = Handoffs::with_agent_tab(3);
        hand_off(&context(&browser)).await.unwrap();
        browser.press_continue(3);
        let text = call(
            &BrowserWaitForUser,
            &context(&browser),
            json!({ "tab": "t3" }),
        )
        .await;
        assert!(text.unwrap().starts_with("done."));
    }

    #[tokio::test]
    async fn a_wait_on_a_tab_never_handed_off_says_so() {
        let browser = Handoffs::with_agent_tab(3);
        browser.tabs.lock().unwrap().push(TabInfo {
            number: 4,
            ..TabInfo::default()
        });
        let text = call(
            &BrowserWaitForUser,
            &context(&browser),
            json!({ "tab": "t4" }),
        )
        .await;
        assert!(text.unwrap().starts_with("not handed off."));
    }

    #[tokio::test]
    async fn a_drive_call_is_refused_while_handed_off_and_runs_after_continue() {
        let browser = Handoffs::with_agent_tab(3);
        hand_off(&context(&browser)).await.unwrap();
        let click = json!({ "ref": "r1" });
        let tabs = browser.tabs().await.unwrap();
        let refusal = held_refusal("browser_click", &click, true, &tabs).expect("refused");
        assert!(
            refusal.contains("the user has control of this tab"),
            "{refusal}"
        );
        browser.press_continue(3);
        let tabs = browser.tabs().await.unwrap();
        assert_eq!(held_refusal("browser_click", &click, true, &tabs), None);
    }

    /// Every tool of this crate, called from outside with arguments aimed at the
    /// held tab, leaves the user's hold as it was: only the user's button clears it.
    #[tokio::test(start_paused = true)]
    async fn no_outside_tool_call_changes_the_users_hold() {
        let mut registry = ToolRegistry::default();
        crate::register(&mut registry);
        for held in [
            ControlState::HandedOff {
                reason: "Sign in".into(),
            },
            ControlState::UserTookOver,
            ControlState::Stopped,
        ] {
            let browser = Handoffs::with_agent_tab(3);
            browser.set(3, held.clone());
            let ctx = context(&browser);
            for def in registry.defs() {
                let tool = registry.find(&def.name).unwrap();
                for args in [
                    json!({ "tab": "t3", "reason": "Let me back in", "timeoutMs": 10 }),
                    json!({ "tab": "t3", "action": "close" }),
                    json!({ "action": "finish" }),
                ] {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(60),
                        as_external(tool.call(&ctx, args)),
                    )
                    .await;
                    let after = browser.state(3);
                    match &held {
                        // A second hand-off only rewords the reason.
                        ControlState::HandedOff { .. } => assert!(
                            matches!(after, Some(ControlState::HandedOff { .. })),
                            "{} changed it to {after:?}",
                            def.name
                        ),
                        _ => assert_eq!(after.as_ref(), Some(&held), "{}", def.name),
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn an_approval_is_allowed_or_denied_by_the_user() {
        for answer in [Approval::Allowed, Approval::Denied] {
            let browser = Handoffs::with_agent_tab(3);
            let asking = {
                let browser = browser.clone();
                tokio::spawn(async move {
                    let detail = ApprovalDetail::UploadFile {
                        name: "report.pdf".into(),
                        bytes: 3,
                        folder: "~/Downloads".into(),
                        site: "https://shop.test".into(),
                    };
                    let timeout = Duration::from_secs(60);
                    browser.request_user_approval(3, detail, timeout).await
                })
            };
            while browser.approvals.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
            browser.press_approval(3, answer);
            assert_eq!(asking.await.unwrap(), Ok(answer));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_approval_nobody_answers_times_out() {
        let browser = Handoffs::with_agent_tab(3);
        let answer = browser
            .request_user_approval(
                3,
                ApprovalDetail::ClearSiteData {
                    origin: "https://shop.test".into(),
                    host: "shop.test".into(),
                    cookies: Some(1),
                    shared: None,
                    local: false,
                    session: false,
                },
                Duration::from_secs(30),
            )
            .await;
        assert_eq!(answer, Ok(Approval::TimedOut));
        assert!(browser.approvals.lock().unwrap().is_empty());
    }

    #[test]
    fn both_tools_name_the_tab_and_the_wait_is_bounded_below_the_socket_limit() {
        let def = BrowserWaitForUser.def();
        assert_eq!(def.input_schema["required"], json!(["tab"]));
        assert_eq!(
            def.input_schema["properties"]["timeoutMs"]["maximum"],
            json!(MAX_WAIT_MS)
        );
        const { assert!(MAX_WAIT_MS < 600_000) };
        assert_eq!(
            BrowserHandOff.def().input_schema["required"],
            json!(["tab", "reason"])
        );
    }

    #[test]
    fn a_wait_never_outlasts_the_documented_maximum() {
        assert_eq!(wait_ms(None), DEFAULT_WAIT_MS);
        assert_eq!(wait_ms(Some(5_000.0)), 5_000);
        assert_eq!(wait_ms(Some(1e18)), MAX_WAIT_MS);
        assert_eq!(wait_ms(Some(f64::INFINITY)), MAX_WAIT_MS);
    }
}
