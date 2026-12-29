//! The findings on the setup page of the Scan tab: what a Red Team scan found on the target,
//! each with "Check again" or with why it takes a new scan, and with "Copy for agent".

use gpui::{
    AnyElement, ClickEvent, Context, Div, FontWeight, ScrollHandle, SharedString, Stateful, div,
    prelude::*, px, rgb,
};
use rever_tools_redteam::findings::Listed;
use rever_tools_redteam::kept::{CheckResult, NeedsScan};
use rever_ui_chat::chat_history_menu::relative_time;
use rever_ui_console::format_time;
use rever_ui_kit::i18n::Lang;

use super::redteam::{
    CRT_DIM, CRT_EDGE, CRT_FG, CRT_GREEN, CRT_HOVER, CRT_PANEL, CRT_VULN, asked_host, question_text,
};
use crate::app::redteam::check_again::{Question, Step};
use crate::app::{Browser, now_ms};

/// The amber of a risk to be careful with.
const CRT_WARN: u32 = 0xe0_a3_3e;

/// The least width of a title beside the buttons. In a list too narrow for it they stand
/// under the title.
const TITLE_MIN_W: f32 = 150.0;
const COPY_MIN_W: f32 = 101.0;

/// Which child of the setup page the findings are.
pub(crate) const FINDINGS_PLACE: usize = 1;

/// Why the finding cannot be checked without a scan. `None` when it can.
fn takes_a_scan(row: &Listed) -> Option<&'static str> {
    let Some(request) = &row.request else {
        // One of a check from before the requests were kept.
        let machine = !row.check.is_empty();
        return Some(if machine {
            "scan.again.notKept"
        } else {
            "scan.again.model"
        });
    };
    Some(match request.needs_scan? {
        NeedsScan::SecondLogin => "scan.again.secondLogin",
        NeedsScan::SignIn => "scan.again.signIn",
        NeedsScan::Private => "scan.again.private",
        NeedsScan::NotKept => "scan.again.notKept",
    })
}

fn result_text(result: CheckResult) -> (&'static str, u32) {
    match result {
        CheckResult::StillThere => ("scan.again.stillThere", CRT_VULN),
        // Red is for what is proven.
        CheckResult::SameSign => ("scan.again.sameSign", CRT_FG),
        CheckResult::NotFound => ("scan.again.notFound", CRT_FG),
        CheckResult::SignedOut => ("scan.again.signedOut", CRT_WARN),
        CheckResult::Refused => ("scan.again.refused", CRT_WARN),
        CheckResult::Down => ("scan.again.down", CRT_WARN),
        CheckResult::Moved => ("scan.again.moved", CRT_WARN),
        CheckResult::OtherAnswer => ("scan.again.otherAnswer", CRT_WARN),
        CheckResult::NotAllowed => ("scan.again.notAllowed", CRT_WARN),
        CheckResult::Unclear => ("scan.again.unclear", CRT_WARN),
    }
}

/// When a check was: the time of day, and for one of another day how long ago.
fn when(at: u64, now: u64, lang: Lang) -> String {
    const DAY: u64 = 20 * 60 * 60 * 1000;
    if now.saturating_sub(at) < DAY {
        format_time(at, lang)
    } else {
        relative_time(at, now, lang)
    }
}

/// The lines of the question before a check of `url`.
fn question_lines(question: Question, url: &str, lang: Lang) -> Vec<String> {
    let own = lang.t("scan.ask.own").replace("{host}", &asked_host(url));
    let what = if question.writes {
        "scan.again.askWrites"
    } else {
        "scan.again.ask"
    };
    let own = question.own_site.then_some(own);
    own.into_iter().chain([lang.t(what).to_owned()]).collect()
}

/// The box of a button of a finding.
fn row_button(id: String) -> Stateful<Div> {
    div()
        .id(SharedString::from(id))
        .flex_none()
        .px(px(8.0))
        .rounded(px(4.0))
        .border_1()
        .border_color(rgb(CRT_EDGE))
        .text_color(rgb(CRT_FG))
}

/// The button that copies the finding `id`. It keeps its width while it says that it `copied`.
fn copy_button(id: &str, copied: bool, lang: Lang) -> Stateful<Div> {
    let says = div().absolute().inset_0().flex().justify_center();
    let says = says.text_color(rgb(CRT_GREEN));
    row_button(format!("copy-for-agent-{id}"))
        .relative()
        .min_w(px(COPY_MIN_W))
        .text_center()
        .cursor_pointer()
        .hover(|s| s.bg(rgb(CRT_HOVER)))
        .child(
            div()
                .when(copied, |label| label.invisible())
                .child(lang.t("scan.again.copy")),
        )
        .when(copied, |button| {
            button.child(says.child(lang.t("copy.copied")))
        })
}

/// One finding with its `buttons`. Under it stands what the last check said, or why it takes
/// a scan.
fn finding_row(
    row: &Listed,
    now: u64,
    buttons: impl IntoIterator<Item = AnyElement>,
    lang: Lang,
) -> Div {
    let severe = ["critical", "high"].contains(&row.severity.as_str());
    let scan = takes_a_scan(row).map(|key| (lang.t(key), CRT_DIM, None));
    let note = scan.or_else(|| {
        let checked = row.checked?;
        let (key, color) = result_text(checked.result);
        Some((lang.t(key), color, Some(when(checked.at, now, lang))))
    });
    div()
        .flex()
        .flex_col()
        .flex_none()
        .gap(px(2.0))
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_start()
                .gap_x(px(8.0))
                .gap_y(px(4.0))
                .child(
                    div()
                        .flex_none()
                        .w(px(58.0))
                        .text_color(rgb(if severe { CRT_VULN } else { CRT_DIM }))
                        .child(row.severity.clone()),
                )
                .child(
                    question_text(row.title.clone())
                        .flex_basis(px(TITLE_MIN_W))
                        .debug_selector(|| "title".to_owned()),
                )
                .child(
                    div()
                        .flex()
                        .flex_none()
                        .gap(px(8.0))
                        .ml_auto()
                        .children(buttons),
                ),
        )
        .children(note.map(|(text, color, at)| {
            div()
                .flex()
                .items_start()
                .gap(px(8.0))
                // Under the title.
                .pl(px(66.0))
                .child(div().min_w_0().text_color(rgb(color)).child(text))
                .children(at.map(|at| div().flex_none().text_color(rgb(CRT_DIM)).child(at)))
        }))
}

/// The box the `rows` scroll in.
fn findings_box(rows: impl IntoIterator<Item = Div>, scroll: &ScrollHandle) -> Stateful<Div> {
    div()
        .id("scan-findings")
        .max_h(px(260.0))
        .overflow_y_scroll()
        .track_scroll(scroll)
        .flex()
        .flex_col()
        .gap(px(8.0))
        .p(px(8.0))
        .rounded(px(6.0))
        .bg(rgb(CRT_PANEL))
        .text_size(px(11.0))
        .children(rows)
}

impl Browser {
    /// The findings of the target in the field. `None` when there are none.
    pub(super) fn findings_section(&self, cx: &Context<Self>) -> Option<AnyElement> {
        let lang = self.lang;
        let found = self.listed_findings(self.views.redteam_target.read(cx).text().trim());
        if found.is_empty() {
            return None;
        }
        let now = now_ms();
        let rows = found.iter().map(|row| {
            let check = self.check_again.as_ref().filter(|check| check.id == row.id);
            let step = check.map(|check| check.step);
            let button = takes_a_scan(row).is_none().then(|| {
                if step == Some(Step::Runs) {
                    let running = div().flex_none().text_color(rgb(CRT_DIM));
                    return running
                        .child(lang.t("scan.again.running"))
                        .into_any_element();
                }
                let id = row.id.clone();
                row_button(format!("check-again-{id}"))
                    // One check at a time.
                    .when(self.checks_again(), |button| button.opacity(0.42))
                    .when(!self.checks_again(), |button| {
                        button.cursor_pointer().hover(|s| s.bg(rgb(CRT_HOVER)))
                    })
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.check_finding_again(&id, cx)
                    }))
                    .child(lang.t("scan.again.button"))
                    .into_any_element()
            });
            let question = check.and_then(|check| match check.step {
                Step::Asks(question) => Some(self.question_box(
                    question_lines(question, check.url(), lang),
                    ["scan.again.yes", "scan.again.no"],
                    Self::answer_check_again,
                    cx,
                )),
                Step::Runs => None,
            });
            let id = row.id.clone();
            let copied = matches!(&self.copied_finding, Some((copied, _)) if *copied == id);
            let copy =
                copy_button(&id, copied, lang).on_click(cx.listener(
                    move |this, _: &ClickEvent, _, cx| this.copy_finding_for_agent(&id, cx),
                ));
            let buttons = button.into_iter().chain([copy.into_any_element()]);
            finding_row(row, now, buttons, lang).children(question)
        });
        let list = findings_box(rows, &self.findings_scroll);
        let title = div()
            .flex()
            .gap(px(5.0))
            .text_size(px(11.0))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(CRT_DIM))
            .child(lang.t("scan.again.title"))
            .child(format!("({})", found.len()));
        let section = div().flex().flex_col().flex_none().gap(px(4.0));
        Some(section.child(title).child(list).into_any_element())
    }
}

#[cfg(test)]
mod tests {
    use gpui::{TestAppContext, Window};
    use rever_tools_redteam::kept::{Checked, KeptRequest};

    use super::*;

    fn row(request: Option<KeptRequest>) -> Listed {
        Listed {
            title: "SQL injection in q".to_owned(),
            severity: "high".to_owned(),
            check: "sqli".to_owned(),
            request,
            ..Listed::default()
        }
    }

    #[test]
    fn a_finding_that_takes_a_scan_says_why_in_one_sentence() {
        let needs = |why| row(Some(KeptRequest::not_kept("sqli_probe", why)));
        let of_model = Listed {
            check: String::new(),
            ..row(None)
        };
        for (row, why) in [
            (of_model, "a model found it"),
            (needs(NeedsScan::SecondLogin), "it takes a second login"),
            (
                needs(NeedsScan::SignIn),
                "its request signs in with a header",
            ),
            (needs(NeedsScan::Private), "its request holds private data"),
            (needs(NeedsScan::NotKept), "its request was not kept"),
            // From before the requests were kept.
            (row(None), "its request was not kept"),
        ] {
            let said = takes_a_scan(&row).map(|key| Lang::En.t(key));
            assert_eq!(said, Some(&*format!("Needs a new scan because {why}.")));
        }
        assert_eq!(takes_a_scan(&row(Some(KeptRequest::default()))), None);
    }

    #[test]
    fn no_result_of_a_check_says_that_it_is_fixed() {
        use CheckResult::*;
        let could_not = [
            SignedOut,
            Refused,
            Down,
            Moved,
            OtherAnswer,
            NotAllowed,
            Unclear,
        ];
        for lang in [Lang::En, Lang::Ko] {
            let said = |result| lang.t(result_text(result).0);
            let start = lang.t("scan.again.down").split_once('.').unwrap().0;
            for result in could_not {
                assert!(said(result).starts_with(start), "{}", said(result));
            }
            assert!(
                ![said(StillThere), said(SameSign), said(NotFound)]
                    .iter()
                    .any(|text| text.starts_with(start))
            );
        }
        assert_eq!(Lang::En.t(result_text(NotFound).0), "Not found this time");
    }

    #[test]
    fn only_a_proven_weakness_is_still_there_in_red() {
        let (proven, sign) = (CheckResult::StillThere, CheckResult::SameSign);
        assert_eq!(result_text(proven).1, CRT_VULN);
        assert_ne!(result_text(sign).1, CRT_VULN);
        assert_ne!(result_text(sign).0, result_text(proven).0);
    }

    #[gpui::test]
    fn a_question_under_the_last_row_in_sight_is_scrolled_into_view(cx: &mut TestAppContext) {
        const LAST: usize = 11;
        struct Rows(ScrollHandle);
        impl Render for Rows {
            fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
                let rows = (0..=LAST).map(|at| {
                    let question = div().h(px(60.0)).debug_selector(|| "question".to_owned());
                    let question = (at == LAST).then_some(question);
                    finding_row(&row(None), 0, None, Lang::En).children(question)
                });
                let list = findings_box(rows, &self.0).debug_selector(|| "list".to_owned());
                div().w(px(500.0)).child(list)
            }
        }
        let (view, cx) = cx.add_window_view(|_, _| Rows(ScrollHandle::new()));
        cx.run_until_parked();
        let below = |cx: &mut gpui::VisualTestContext| {
            let list = cx.debug_bounds("list").unwrap();
            f32::from(cx.debug_bounds("question").unwrap().bottom() - list.bottom())
        };
        assert!(below(cx) > 60.0, "{}", below(cx));
        view.update(cx, |rows, cx| {
            rows.0.scroll_to_item(LAST);
            cx.notify();
        });
        cx.run_until_parked();
        assert!(below(cx) < 0.5, "{}", below(cx));
    }

    #[test]
    fn a_question_says_whose_site_it_is_and_that_the_check_writes() {
        let ask = |own_site, writes| {
            let url = "https://notes.own-site.test:8443/a";
            question_lines(Question { own_site, writes }, url, Lang::En)
        };
        assert_eq!(ask(true, false).len(), 2);
        assert_eq!(
            ask(true, false)[0],
            "You proved that notes.own-site.test:8443 is yours."
        );
        let writes = ask(false, true);
        assert_eq!(writes.len(), 1);
        assert!(writes[0].starts_with("This check writes again with the login of this browser."));
        assert_eq!(ask(true, true)[1], writes[0]);
        assert_ne!(ask(true, false)[1], writes[0]);
    }

    #[test]
    fn a_check_of_another_day_says_how_long_ago_it_was() {
        let (hour, now) = (60 * 60 * 1000, 1_798_000_000_000);
        assert_eq!(
            when(now - hour, now, Lang::En),
            format_time(now - hour, Lang::En)
        );
        assert_eq!(when(now - 49 * hour, now, Lang::En), "2 days ago");
        assert_eq!(when(now - 49 * hour, now, Lang::Ko), "그저께");
    }

    /// Where the title, the two buttons and the row stand in a list `width` wide.
    fn places(width: f32, cx: &mut TestAppContext) -> [gpui::Bounds<gpui::Pixels>; 4] {
        struct Row(f32);
        impl Render for Row {
            fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
                let again = row_button("again".to_owned())
                    .debug_selector(|| "again".to_owned())
                    .child("Check again");
                let copy = copy_button("f1", false, Lang::En);
                let copy = copy.debug_selector(|| "copy".to_owned());
                let buttons = [again.into_any_element(), copy.into_any_element()];
                let long = Listed {
                    title: "SQL injection in the parameter q of GET /api/items/search ".repeat(3),
                    checked: Some(Checked {
                        result: CheckResult::OtherAnswer,
                        at: 0,
                    }),
                    ..row(Some(KeptRequest::default()))
                };
                let row = finding_row(&long, 0, buttons, Lang::En);
                div()
                    .w(px(self.0))
                    .text_size(px(11.0))
                    .flex()
                    .flex_col()
                    .child(row.debug_selector(|| "row".to_owned()))
            }
        }
        let (_, cx) = cx.add_window_view(|_, _| Row(width));
        cx.run_until_parked();
        ["title", "again", "copy", "row"].map(|name| cx.debug_bounds(name).unwrap())
    }

    #[gpui::test]
    fn a_long_title_wraps_beside_its_buttons(cx: &mut TestAppContext) {
        for width in [488.0, 664.0] {
            let [title, again, copy, row] = places(width, cx);
            assert_eq!(f32::from(row.size.width), width);
            assert_eq!(f32::from(copy.right()), width, "{copy:?}");
            assert!(again.right() < copy.left(), "{again:?} {copy:?}");
            assert_eq!((again.top(), copy.top()), (title.top(), title.top()));
            assert!(title.right() < again.left(), "{title:?} {again:?}");
            assert!(title.size.height > copy.size.height, "{title:?}");
        }
    }

    #[gpui::test]
    fn the_buttons_stand_under_the_title_in_a_list_too_narrow_for_both(cx: &mut TestAppContext) {
        let [title, again, copy, row] = places(308.0, cx);
        assert_eq!(f32::from(title.right()), 308.0, "{title:?}");
        assert!(again.top() >= title.bottom(), "{title:?} {again:?}");
        assert_eq!(again.top(), copy.top());
        assert!(again.right() < copy.left(), "{again:?} {copy:?}");
        assert_eq!(f32::from(copy.right()), 308.0, "{copy:?}");
        assert!(copy.bottom() < row.bottom(), "{copy:?} {row:?}");
    }

    #[gpui::test]
    fn the_copy_button_keeps_its_size_while_it_says_copied(cx: &mut TestAppContext) {
        struct Buttons;
        impl Render for Buttons {
            fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
                let button = |name: &'static str, copied, lang| {
                    copy_button(name, copied, lang).debug_selector(|| name.to_owned())
                };
                div().flex().flex_col().items_start().children([
                    button("en", false, Lang::En),
                    button("en copied", true, Lang::En),
                    button("ko", false, Lang::Ko),
                    button("ko copied", true, Lang::Ko),
                ])
            }
        }
        let (_, cx) = cx.add_window_view(|_, _| Buttons);
        cx.run_until_parked();
        for (button, copied) in [("en", "en copied"), ("ko", "ko copied")] {
            let size = cx.debug_bounds(button).unwrap().size;
            assert!(f32::from(size.width) >= COPY_MIN_W, "{size:?}");
            assert_eq!(size, cx.debug_bounds(copied).unwrap().size);
        }
    }
}
