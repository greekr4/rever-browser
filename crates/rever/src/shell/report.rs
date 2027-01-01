//! The finished scan's report in its own window — the Electron app kept the
//! report inside the popup; here it gets a dedicated window so a long report
//! stays readable while the dialog is closed. Content is a snapshot: reports
//! are final when they land.

use crate::scan::{ScanPurpose, ScanRun};
use gpui::{
    ClipboardItem, Context, FontWeight, Render, WeakEntity, Window, div, prelude::*, px, rgb,
};
use rever_core::paths::file_name;
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::theme::{Theme, ThemeMode};

/// The title key and Markdown filename prefix for the finished scan.
pub(crate) fn report_identity(purpose: ScanPurpose) -> (&'static str, &'static str) {
    match purpose {
        ScanPurpose::ApiScan => ("scan.report.apiTitle", "api-scan"),
        ScanPurpose::RedTeam => ("scan.report.title", "redteam"),
    }
}

pub(crate) fn save_report_markdown(
    purpose: ScanPurpose,
    target: &str,
    report: &str,
) -> std::io::Result<std::path::PathBuf> {
    let (_, prefix) = report_identity(purpose);
    save_report(prefix, target, "md", report)
}

/// A scan's HTML report, as `~/Downloads/<prefix>-<host>-<date>-<time>.html`.
/// The prefix names the scan: `redteam` or `apiscan`.
pub(crate) fn save_report_html(
    prefix: &str,
    target: &str,
    html: &str,
) -> std::io::Result<std::path::PathBuf> {
    save_report(prefix, target, "html", html)
}

/// The one file a finished scan has for its HTML report, and a hash of what it holds.
#[derive(Default)]
pub struct ReportFile(Option<(std::path::PathBuf, u64)>);

impl ReportFile {
    /// Puts `html` into the file, which `create` makes the first time, and gives its path.
    /// A file that is still there and got the same `html` stays as it is.
    pub(crate) fn hold(
        &mut self,
        html: &str,
        create: impl FnOnce(&str) -> std::io::Result<std::path::PathBuf>,
    ) -> std::io::Result<std::path::PathBuf> {
        use std::hash::{DefaultHasher, Hash as _, Hasher as _};
        let mut hasher = DefaultHasher::new();
        html.hash(&mut hasher);
        let new = hasher.finish();
        let path = match self.0.take() {
            Some((path, held)) if held == new && path.exists() => path,
            Some((path, held)) => {
                // Kept also when the write fails: the next try is for the same file.
                self.0 = Some((path.clone(), held));
                std::fs::write(&path, html)?;
                path
            }
            None => create(html)?,
        };
        self.0 = Some((path.clone(), new));
        Ok(path)
    }
}

/// An API scan's map, as `~/Downloads/apiscan-<host>-<date>-<time>.md`.
pub(crate) fn save_api_map(target: &str, map: &str) -> std::io::Result<std::path::PathBuf> {
    save_report("apiscan", target, "md", map)
}

fn save_report(
    prefix: &str,
    target: &str,
    extension: &str,
    content: &str,
) -> std::io::Result<std::path::PathBuf> {
    let host = url::Url::parse(target)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| "site".to_owned());
    // `2026-12-11T09:54:03.000Z` as `2026-12-11-095403` (UTC).
    let stamp = rever_core::time::to_iso_string(crate::app::now_ms())
        .and_then(|iso| {
            Some(format!(
                "{}-{}",
                iso.get(..10)?,
                iso.get(11..19)?.replace(':', "")
            ))
        })
        .unwrap_or_else(|| "report".to_owned());
    let dir = std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default()).join("Downloads");
    write_new(
        &dir,
        &file_name(&format!("{prefix}-{host}-{stamp}")),
        extension,
        content,
    )
}

/// Write `content` to `<dir>/<stem>.<extension>`, or to `<stem>-2`, `-3`… when that
/// file exists: an earlier report is never overwritten.
fn write_new(
    dir: &std::path::Path,
    stem: &str,
    extension: &str,
    content: &str,
) -> std::io::Result<std::path::PathBuf> {
    use std::io::Write as _;
    for n in 1.. {
        let name = match n {
            1 => format!("{stem}.{extension}"),
            n => format!("{stem}-{n}.{extension}"),
        };
        let path = dir.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                file.write_all(content.as_bytes())?;
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    unreachable!("an unbounded range ends only by returning")
}

pub struct ReportWindow {
    purpose: ScanPurpose,
    target: String,
    report: String,
    findings: u32,
    /// Non-loopback target: the safety fence held the active probes off, so 0
    /// findings reads as "fenced", not "clean".
    fenced: bool,
    lang: Lang,
    theme_mode: ThemeMode,
    /// The main window, which holds the scan and opens the HTML report in a tab.
    browser: WeakEntity<crate::app::Browser>,
}

impl ReportWindow {
    pub fn new(
        scan: &ScanRun,
        lang: Lang,
        theme_mode: ThemeMode,
        browser: WeakEntity<crate::app::Browser>,
    ) -> Self {
        Self {
            purpose: scan.purpose(),
            target: scan.target().to_owned(),
            report: scan.report.clone(),
            findings: scan.findings,
            fenced: scan.fenced(),
            lang,
            theme_mode,
            browser,
        }
    }
}

impl Render for ReportWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::resolve(self.theme_mode, window.appearance());
        let lang = self.lang;
        let hover = theme.chrome_hover;
        let host = url::Url::parse(&self.target)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_else(|| self.target.clone());
        let findings = self.findings;
        let report = self.report.clone();

        let btn = |id: &'static str, label: &str| {
            div()
                .id(id)
                .px(px(10.0))
                .py(px(4.0))
                .rounded(px(5.0))
                .border_1()
                .border_color(theme.border_2)
                .text_size(px(12.0))
                .text_color(theme.text)
                .cursor_pointer()
                .hover(move |style| style.bg(hover))
                .child(label.to_owned())
        };

        let toolbar = div()
            .flex()
            .flex_none()
            .items_center()
            .gap(px(10.0))
            .px(px(14.0))
            .py(px(8.0))
            .bg(theme.bg_bar)
            .border_b_1()
            .border_color(theme.border)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .font_family("monospace")
                    .text_size(px(12.0))
                    .text_color(theme.text_dim)
                    .child(host),
            )
            .child(
                div()
                    .text_size(px(12.0))
                    .text_color(rgb(0xe0_a3_3e))
                    .child(format!("{findings} {}", lang.t("scan.panel.findings"))),
            )
            .child(
                btn("report-copy", lang.t("scan.panel.copy")).on_click(cx.listener(
                    |this, _: &gpui::ClickEvent, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(this.report.clone()));
                    },
                )),
            )
            .child(
                btn("report-save", lang.t("scan.panel.save")).on_click(cx.listener(
                    |this, _: &gpui::ClickEvent, _, _| {
                        if let Ok(path) =
                            save_report_markdown(this.purpose, &this.target, &this.report)
                        {
                            #[cfg(target_os = "macos")]
                            std::process::Command::new("open")
                                .arg("-R")
                                .arg(&path)
                                .spawn()
                                .ok();
                        }
                    },
                )),
            )
            .child(
                btn("report-html", lang.t("scan.panel.html")).on_click(cx.listener(
                    |this, _: &gpui::ClickEvent, _, cx| {
                        let _ = this
                            .browser
                            .update(cx, |browser, cx| browser.open_report_html(cx));
                    },
                )),
            );

        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme.bg)
            .text_color(theme.text)
            .child(toolbar)
            .when(self.fenced && findings == 0, |root| {
                root.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .px(px(14.0))
                        .py(px(10.0))
                        .bg(theme.surface_3)
                        .border_b_1()
                        .border_color(theme.border)
                        .text_size(px(12.0))
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme.status_warn)
                                .child(format!("🛡 {}", lang.t("scan.panel.fenced"))),
                        )
                        .child(
                            div()
                                .text_color(theme.text_dim)
                                .child(lang.t("scan.panel.fencedNote")),
                        ),
                )
            })
            .child(
                div()
                    .id("report-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p(px(18.0))
                    .text_size(px(13.0))
                    .child(
                        rever_ui_markdown::markdown::markdown(&report, &theme)
                            .id("report-markdown")
                            .lang(lang),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_title_and_save_prefix_follow_the_finished_scan() {
        use crate::scan::ScanPurpose::{ApiScan, RedTeam};

        let identity = |purpose, lang: Lang| {
            let (title, prefix) = report_identity(purpose);
            (lang.t(title), prefix)
        };
        assert_eq!(identity(ApiScan, Lang::En), ("API Scan Report", "api-scan"));
        assert_eq!(identity(ApiScan, Lang::Ko), ("API Scan 보고서", "api-scan"));
        assert_eq!(identity(RedTeam, Lang::En), ("Red Team Report", "redteam"));
        assert_eq!(identity(RedTeam, Lang::Ko), ("Red Team 보고서", "redteam"));
    }

    #[test]
    fn a_scan_has_one_report_file_that_changes_only_with_the_report() {
        let name = format!("rever-report-file-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let mut file = ReportFile::default();
        let mut open = |html: &str| file.hold(html, |html| write_new(&dir, "a", "html", html));
        let path = open("one").unwrap();
        // The user marked something in it. The same report leaves that alone.
        std::fs::write(&path, "one, marked").unwrap();
        assert_eq!(open("one").unwrap(), path);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one, marked");
        // A check again changed the report, and then the file is gone.
        assert_eq!(open("two").unwrap(), path);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(open("two").unwrap(), path);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_new_never_overwrites_an_earlier_report() {
        let dir = std::env::temp_dir().join(format!("rever-report-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = write_new(&dir, "apiscan-h-2026-12-11-095403", "html", "one").unwrap();
        let second = write_new(&dir, "apiscan-h-2026-12-11-095403", "html", "two").unwrap();
        assert_ne!(first, second);
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "one");
        assert!(second.ends_with("apiscan-h-2026-12-11-095403-2.html"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
