//! "Check again" on a finding of the Scan tab: one machine check on the request that found it,
//! without a model ([`crate::scan::check_again`]). It holds the scope that a Red Team scan of
//! the same address would hold, and asks what such a scan asks.

mod for_agent;

use std::rc::Rc;
use std::time::Duration;

use futures::channel::oneshot;
use gpui::{ClipboardItem, Context, Task};
use rever_tools_api::tool::ToolContext;
use rever_tools_redteam::findings::{
    Finding, Listed, export_scan_findings, list_findings, listed, save_check, store_version,
};
use rever_tools_redteam::kept::{CheckResult, Checked, KeptRequest};

use super::history::{SINCE, since_without_removed};
use super::{Browser, ScanHold, ToolAllow, now_ms, tool_registry};
use crate::scan::{ScanRun, is_own_site};
use crate::shell::findings_list::FINDINGS_PLACE;

/// How long a button says that it copied.
const COPIED: Duration = Duration::from_millis(1500);

/// The finding whose button says so, and what ends that.
pub(crate) type CopiedFinding = Option<(String, Task<()>)>;

/// The finding that is checked again, from the click until its result is there.
pub(crate) struct CheckAgain {
    pub(crate) id: String,
    pub(crate) step: Step,
    kept: KeptRequest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Asks(Question),
    Runs,
}

/// What the user is asked before a check. One yes answers it whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Question {
    /// The site is one the user proved: a scan runs its machine checks there only after a yes.
    pub(crate) own_site: bool,
    /// The check writes again.
    pub(crate) writes: bool,
}

impl Question {
    /// `None` when the check of `kept` runs without one.
    fn about(kept: &KeptRequest) -> Option<Self> {
        let question = Self {
            own_site: is_own_site(&kept.url),
            writes: kept.writes(),
        };
        (question.own_site || question.writes).then_some(question)
    }
}

impl CheckAgain {
    fn of(id: &str, kept: KeptRequest) -> Self {
        Self {
            id: id.to_owned(),
            step: Question::about(&kept).map_or(Step::Runs, Step::Asks),
            kept,
        }
    }

    /// The address that is checked.
    pub(crate) fn url(&self) -> &str {
        &self.kept.url
    }
}

/// The rows of the last list and what they were listed for: the page is drawn far more often
/// than the findings change, and a list copies every kept request.
#[derive(Default)]
pub(crate) struct LastList {
    of: Option<(String, Vec<String>, u64)>,
    rows: Rc<[Listed]>,
}

impl LastList {
    /// [`listed`], made again only when something of it changed.
    fn rows(&mut self, ctx: &ToolContext, target: &str, of_scan: Vec<String>) -> Rc<[Listed]> {
        // The version first: a change in between is in the next list.
        let of = (target.to_owned(), of_scan, store_version(ctx));
        if self.of.as_ref() != Some(&of) {
            self.rows = listed(ctx, target, &of.1).into();
            self.of = Some(of);
        }
        self.rows.clone()
    }
}

/// Take for a check what a scan of `url` would hold, with the user's yes to it or without.
fn hold_for(slot: &mut Option<ScanHold>, url: &str, own_yes: bool, allow: &ToolAllow) {
    let mut scan = ScanRun::new(url, 1, "full");
    if own_yes {
        scan.allow_own_site();
    }
    ScanHold::take(slot, &mut scan, allow);
}

/// Writes what came of checking `id` into the report of the finished `scan`. False when that
/// scan did not find it.
fn note_in_report(ctx: &ToolContext, scan: &mut ScanRun, id: &str, checked: Checked) -> bool {
    change_findings(ctx, scan, |findings| {
        let row = findings.iter_mut().find(|row| row.text("id") == id);
        row.map(|row| row.note_check(checked)).is_some()
    })
}

/// Takes the findings that somebody removed since then out of the report of the finished
/// `scan`.
pub(super) fn drop_removed(ctx: &ToolContext, scan: &mut ScanRun) {
    let dropped = change_findings(ctx, scan, |findings| {
        let (stored, before) = (list_findings(ctx), findings.len());
        findings.retain(|row| stored.iter().any(|kept| kept.text("id") == row.text("id")));
        findings.len() < before
    });
    let Some(input) = scan.html_input.as_ref().filter(|_| dropped) else {
        return;
    };
    // What the report says about the last scan stands in front of the findings.
    let listed = export_scan_findings(ctx, scan.target(), input.findings.clone());
    let above = scan.report.split_once(&listed).map(|(above, _)| above);
    let Some(old) = above.and_then(|above| Some(above[above.find(SINCE)?..].to_owned())) else {
        return;
    };
    let new = since_without_removed(ctx, scan, &input.findings);
    scan.renew_report(&old, &new);
}

/// Writes the findings in the report of the finished `scan` anew when `change` says that it
/// changed them.
fn change_findings(
    ctx: &ToolContext,
    scan: &mut ScanRun,
    change: impl FnOnce(&mut Vec<Finding>) -> bool,
) -> bool {
    let target = scan.target().to_owned();
    let Some(input) = scan.html_input.as_mut() else {
        return false;
    };
    let before = input.findings.clone();
    if !change(&mut input.findings) {
        return false;
    }
    let old = export_scan_findings(ctx, &target, before);
    let new = export_scan_findings(ctx, &target, input.findings.clone());
    // The old text differs when the capture lost its robots.txt since then. Such a report
    // stays as it is, and the list and the next export have the result.
    scan.renew_report(&old, &new);
    true
}

impl Browser {
    /// The findings the setup page lists for the `target` in its field: those of its site,
    /// and of the scan on screen when it was a scan of it.
    pub(crate) fn listed_findings(&self, target: &str) -> Rc<[Listed]> {
        let address = rever_core::address::normalize_address(target);
        let scan = self.scan.as_ref().filter(|scan| scan.target() == address);
        let input = scan.and_then(|scan| scan.html_input.as_ref());
        let of_scan = input
            .into_iter()
            .flat_map(|input| &input.findings)
            .map(|row| row.text("id").to_owned())
            .collect();
        let mut last = self.last_list.borrow_mut();
        last.rows(&self.tool_context, target, of_scan)
    }

    /// Whether a check holds the scope now. No scan and no agent turn starts meanwhile.
    pub(crate) fn checks_again(&self) -> bool {
        matches!(&self.check_again, Some(check) if check.step == Step::Runs)
    }

    /// Take the question about a check off the page. A check that runs goes on.
    pub(super) fn drop_check_question(&mut self) {
        if !self.checks_again() {
            self.check_again = None;
        }
    }

    /// The button on the finding `id`: runs its check, or asks first.
    pub(crate) fn check_finding_again(&mut self, id: &str, cx: &mut Context<Self>) {
        if self.redteam_running || self.checks_again() {
            return;
        }
        // One question at a time.
        self.scan_target.ask = None;
        self.check_again = None;
        self.redteam_notice = None;
        cx.notify();
        let target = self.views.redteam_target.read(cx).text().trim().to_owned();
        let rows = self.listed_findings(&target);
        let Some(at) = rows.iter().position(|row| row.id == id) else {
            return;
        };
        let Some(kept) = rows[at].request.clone() else {
            return;
        };
        if kept.needs_scan.is_some() || !self.can_start_scan(&kept.url, true, cx) {
            return;
        }
        let check = CheckAgain::of(id, kept);
        if check.step == Step::Runs {
            self.run_check_again(check, false, cx);
        } else {
            self.pending_focus = Some(self.scan_ask_focus.clone());
            self.check_again = Some(check);
            // It opens under the row, which may be the last one in sight.
            self.findings_scroll.scroll_to_item(at);
            self.scan_page_scroll.scroll_to_item(FINDINGS_PLACE);
        }
    }

    /// The button on the finding `id` that copies it as a task for a coding agent.
    pub(crate) fn copy_finding_for_agent(&mut self, id: &str, cx: &mut Context<Self>) {
        cx.notify();
        // Without a text somebody removed the finding, and the next list says so.
        let Some(text) = for_agent::finding_for_agent(&self.tool_context, id) else {
            return;
        };
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        let ends = cx.spawn(async move |this, cx| {
            cx.background_executor().timer(COPIED).await;
            let _ = this.update(cx, |this, cx| {
                this.copied_finding = None;
                cx.notify();
            });
        });
        self.copied_finding = Some((id.to_owned(), ends));
    }

    /// The user's answer to the question. A no leaves the finding as it is.
    pub(crate) fn answer_check_again(&mut self, yes: bool, cx: &mut Context<Self>) {
        if self.checks_again() {
            return;
        }
        cx.notify();
        if let Some(check) = self.check_again.take()
            && let Step::Asks(question) = check.step
            && yes
        {
            // The yes is for this check only: nothing keeps it for another one.
            self.run_check_again(check, question.own_site, cx);
        }
    }

    fn run_check_again(&mut self, mut check: CheckAgain, own_yes: bool, cx: &mut Context<Self>) {
        // An agent at work would lose its scope in the middle of a turn.
        if self.agent_busy {
            self.redteam_notice = Some("scan.again.busy");
            return;
        }
        check.step = Step::Runs;
        hold_for(
            &mut self.scan_fence,
            check.url(),
            own_yes,
            &crate::agent::SCAN_TOOL_ALLOW,
        );
        let (id, kept) = (check.id.clone(), check.kept.clone());
        self.check_again = Some(check);
        let (done, result) = oneshot::channel();
        let app = self.tool_context.clone();
        std::thread::spawn(move || {
            let _ = done.send(crate::scan::check_again(
                &kept,
                own_yes,
                &app,
                tool_registry,
            ));
        });
        cx.spawn(async move |this, cx| {
            // A check that broke off says nothing, and its scope goes back all the same.
            let result = result.await.unwrap_or(CheckResult::Unclear);
            let _ = this.update(cx, |this, cx| this.check_again_ended(&id, result, cx));
        })
        .detach();
    }

    fn check_again_ended(&mut self, id: &str, result: CheckResult, cx: &mut Context<Self>) {
        self.check_again = None;
        self.release_scan_fence();
        let checked = Checked {
            result,
            at: now_ms(),
        };
        save_check(&self.tool_context, id, checked);
        if let Some(scan) = self.scan.as_mut()
            && note_in_report(&self.tool_context, scan, id, checked)
            && let Some(window) = self.redteam_report_win
        {
            // A window that shows the report has the result too. It stays where it is.
            let report = crate::shell::report::ReportWindow::new(
                scan,
                self.lang,
                self.theme_mode,
                cx.weak_entity(),
            );
            let _ = window.update(cx, |view, _, cx| {
                *view = report;
                cx.notify();
            });
        }
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rever_scope::fence::judges_tools;
    use rever_scope::scope::{clear_scope, get_scope, scan_limit, set_scope};
    use rever_tools_api::tool::NoBrowser;
    use rever_tools_redteam::findings::{MachineFinding, persist_machine_findings, scan_findings};
    use rever_ui_kit::i18n::Lang;

    use super::*;
    use crate::scan::{Scratch, own_hosts_for_test};

    fn kept(tool: &str, method: &str, url: &str) -> KeptRequest {
        KeptRequest {
            tool: tool.to_owned(),
            method: method.to_owned(),
            url: url.to_owned(),
            status: Some(200),
            ..KeptRequest::default()
        }
    }

    #[test]
    fn a_check_that_writes_or_goes_to_an_own_site_asks_first() {
        let _own = own_hosts_for_test(&["notes.own-site.test"]);
        let (local, own) = ("http://localhost:3000/a", "https://notes.own-site.test/a");
        let asks = |own_site, writes| Step::Asks(Question { own_site, writes });
        for (tool, method, url, step) in [
            ("cors_probe", "GET", local, Step::Runs),
            ("race_probe", "GET", local, asks(false, true)),
            ("file_upload_probe", "POST", local, asks(false, true)),
            ("csrf_probe", "POST", local, asks(false, true)),
            ("cors_probe", "GET", own, asks(true, false)),
            ("race_probe", "POST", own, asks(true, true)),
        ] {
            let check = CheckAgain::of("f1", kept(tool, method, url));
            assert_eq!(check.step, step, "{tool} {method} {url}");
        }
    }

    #[test]
    fn the_list_is_made_again_only_when_something_of_it_changed() {
        let dir = Scratch::new("check-again-list");
        let ctx = ToolContext::new(Arc::default(), Arc::new(NoBrowser), dir.path().to_owned());
        let url = "http://localhost:3000/api/items";
        let finding = MachineFinding {
            url: url.to_owned(),
            title: "Another site can read the answer".to_owned(),
            category: "vuln".to_owned(),
            severity: "high".to_owned(),
            check: "cors".to_owned(),
            confirmed: true,
            request: Some(kept("cors_probe", "GET", url)),
            ..MachineFinding::default()
        };
        persist_machine_findings(&ctx, vec![finding]);
        let mut last = LastList::default();
        let first = last.rows(&ctx, "localhost:3000", Vec::new());
        assert_eq!((first.len(), first[0].checked), (1, None));
        let same = last.rows(&ctx, "localhost:3000", Vec::new());
        assert!(Rc::ptr_eq(&first, &same));
        let checked = Checked {
            result: CheckResult::NotFound,
            at: 1,
        };
        save_check(&ctx, &first[0].id, checked);
        let after = last.rows(&ctx, "localhost:3000", Vec::new());
        assert_eq!(after[0].checked, Some(checked));
        assert!(last.rows(&ctx, "localhost:9000", Vec::new()).is_empty());
        let of_scan = vec![first[0].id.clone()];
        assert_eq!(last.rows(&ctx, "localhost:9000", of_scan).len(), 1);
    }

    #[test]
    fn a_check_has_the_scope_of_its_target_alone_and_gives_it_back() {
        let _serial = crate::intercept::fence_serial();
        set_scope(&["before.example"]);
        let (allow, mut slot) = (ToolAllow::new(None), None);
        hold_for(&mut slot, "http://127.0.0.1:8099/api/a?b=1", false, &allow);
        let during = (scan_limit(), get_scope().domains);
        // What its tools send is held to the rule for a site of the user, as in a scan.
        let judged = judges_tools();
        slot.take().unwrap().release(&allow);
        let after = (scan_limit(), get_scope().domains);
        assert!(judged && !judges_tools());
        clear_scope();
        let target = vec!["localhost:8099".to_owned()];
        assert_eq!(during, (Some(target.clone()), target));
        assert_eq!(after, (None, vec!["before.example".to_owned()]));
    }

    #[test]
    fn the_report_on_screen_says_what_the_check_said_and_keeps_its_notes() {
        let dir = Scratch::new("check-again-report");
        let ctx = ToolContext::new(Arc::default(), Arc::new(NoBrowser), dir.path().to_owned());
        let url = "http://localhost:3000/api/items";
        let finding = MachineFinding {
            url: url.to_owned(),
            title: "Another site can read the answer".to_owned(),
            category: "vuln".to_owned(),
            severity: "high".to_owned(),
            check: "cors".to_owned(),
            confirmed: true,
            request: Some(kept("cors_probe", "GET", url)),
            ..MachineFinding::default()
        };
        persist_machine_findings(&ctx, vec![finding]);
        let mut scan = ScanRun::new("localhost:3000", 1, "full");
        let findings = scan_findings(&ctx, scan.target(), 0);
        let id = findings[0].text("id").to_owned();
        let report = export_scan_findings(&ctx, scan.target(), findings.clone());
        let whole = format!("## Above it\n\n{report}\n\n## Below it\n");
        scan.set_report(Ok(whole), Lang::En);
        let input = crate::app::redteam::red_team_input(&scan, &[], &[], findings, Lang::En);
        scan.html_input = Some(Box::new(input));

        let checked = Checked {
            result: CheckResult::NotFound,
            at: 1_798_000_000_000,
        };
        assert!(!note_in_report(&ctx, &mut scan, "another", checked));
        assert!(note_in_report(&ctx, &mut scan, &id, checked));
        let line = "**Machine check run again:** not found this time (2026-12-23";
        for text in [
            &scan.report,
            &scan.html_input.as_ref().unwrap().findings_markdown,
        ] {
            assert!(text.starts_with("## Above it\n\n# "), "{text}");
            assert!(text.ends_with("## Below it\n"), "{text}");
            assert_eq!(text.matches(line).count(), 1, "{text}");
            assert!(!text.contains("cors_probe"), "{text}");
        }
        let html = rever_scan_report::render(scan.html_input.as_ref().unwrap());
        assert!(html.contains("not found this time (2026-12-23"), "{html}");
        assert!(!html.contains("cors_probe"), "{html}");
        // The next check replaces the result.
        let checked = Checked {
            result: CheckResult::StillThere,
            ..checked
        };
        assert!(note_in_report(&ctx, &mut scan, &id, checked));
        assert!(!scan.report.contains(line) && scan.report.contains("still there"));

        let since = format!(
            "{SINCE}2026-12-22 04:26 UTC\n\n### New (1)\n\n- **Another site can read the answer**\n\n"
        );
        scan.renew_report("## Above it\n\n", &format!("## Above it\n\n{since}"));
        // Nobody removed one, and then somebody does.
        let before = scan.report.clone();
        drop_removed(&ctx, &mut scan);
        assert_eq!(scan.report, before);
        std::fs::write(dir.path().join("findings.json"), "[]").unwrap();
        let ctx = ToolContext::new(Arc::default(), Arc::new(NoBrowser), dir.path().to_owned());
        drop_removed(&ctx, &mut scan);
        let input = scan.html_input.as_ref().unwrap();
        assert!(input.findings.is_empty());
        for text in [&scan.report, &rever_scan_report::render(input)] {
            assert!(!text.contains("Another site can read the answer"), "{text}");
        }
        assert!(
            scan.report.starts_with("## Above it\n\nNo findings"),
            "{}",
            scan.report
        );
    }
}
