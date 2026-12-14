//! The scan tab's page: what a running or finished scan does, drawn by the app. A
//! header with the target and the counts, the page of one agent large and live, and
//! the scan log under it. The page is shown only: no input reaches it from here.

use gpui::{
    AnyElement, Bounds, ClickEvent, Context, FontWeight, Pixels, ScrollEvent, canvas, div, point,
    prelude::*, px, relative, rgb, size,
};

use super::redteam::{
    CRT_BG, CRT_DIM, CRT_EDGE, CRT_FG, CRT_GREEN, CRT_HOVER, CRT_INFO, CRT_PANEL, CRT_PANEL_2,
    CRT_VULN, MONO, log_rows, mmss,
};
use crate::app::{Browser, PageFrame};
use crate::scan::{ScanPurpose, shown_agent};

/// Agent 1, 2 and 3 in green, blue and amber, then the same again.
pub(super) fn agent_color(number: u32) -> u32 {
    [CRT_GREEN, CRT_INFO, 0xe0_a3_3e][(number.max(1) as usize - 1) % 3]
}

/// The largest box of the page's shape that fits in `bounds`, centred.
fn fit_inside(bounds: Bounds<Pixels>, width: u32, height: u32) -> Bounds<Pixels> {
    if width == 0 || height == 0 {
        return bounds;
    }
    let (w, h) = (f32::from(bounds.size.width), f32::from(bounds.size.height));
    let scale = (w / width as f32).min(h / height as f32);
    let (fw, fh) = (width as f32 * scale, height as f32 * scale);
    Bounds::new(
        point(
            bounds.origin.x + px((w - fw) / 2.0),
            bounds.origin.y + px((h - fh) / 2.0),
        ),
        size(px(fw), px(fh)),
    )
}

/// The path and query of a page address, or the address when it has none.
fn path_of(page: &str) -> String {
    url::Url::parse(page).map_or_else(
        |_| page.to_owned(),
        |url| match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        },
    )
}

impl Browser {
    pub(super) fn scan_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let Some(scan) = self.scan.as_ref() else {
            return div()
                .id("scan-page")
                .flex_1()
                .size_full()
                .bg(rgb(CRT_BG))
                .into_any_element();
        };
        let running = self.redteam_running;
        let api = scan.purpose() == ScanPurpose::ApiScan;
        let agents = &self.scan_agents;
        let agent = shown_agent(agents, self.scan_view_agent);
        let working = agents.iter().filter(|agent| agent.working).count();
        let host = url::Url::parse(scan.target())
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_else(|| scan.target().to_owned());
        let hover = rgb(CRT_HOVER);

        let stat = |label: &str, value: String| {
            div()
                .flex()
                .items_baseline()
                .gap(px(4.0))
                .child(div().text_color(rgb(CRT_DIM)).child(label.to_owned()))
                .child(
                    div()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(CRT_FG))
                        .child(value),
                )
        };
        let (count_label, count) = if api {
            ("Endpoints", scan.site_endpoints() as u32)
        } else {
            ("Findings", scan.findings)
        };
        let button = div()
            .id("scan-view-button")
            .px(px(10.0))
            .py(px(3.0))
            .rounded(px(5.0))
            .border_1()
            .cursor_pointer()
            .hover(move |s| s.bg(hover));
        let button = if running {
            button
                .border_color(rgb(CRT_VULN))
                .text_color(rgb(CRT_VULN))
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.stop_redteam(cx)))
                .child("Stop")
        } else {
            button
                .border_color(rgb(CRT_EDGE))
                .text_color(rgb(CRT_FG))
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.redteam_open = true;
                    cx.notify();
                }))
                .child("Results")
        };
        let pill = if running && working > 0 {
            format!("{working} working")
        } else if running {
            "Starting".to_owned()
        } else {
            "Done".to_owned()
        };
        let header = div()
            .flex()
            .items_center()
            .gap(px(14.0))
            .px(px(14.0))
            .py(px(8.0))
            .bg(rgb(CRT_PANEL_2))
            .border_b_1()
            .border_color(rgb(CRT_EDGE))
            .text_size(px(12.0))
            .child(
                div()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(CRT_GREEN))
                    .child(if api {
                        "rever ❯ api scan"
                    } else {
                        "rever ❯ red team"
                    }),
            )
            .child(div().text_color(rgb(CRT_FG)).child(host))
            .child(
                div()
                    .px(px(8.0))
                    .py(px(1.0))
                    .rounded(px(9.0))
                    .border_1()
                    .border_color(rgb(CRT_EDGE))
                    .text_size(px(11.0))
                    .text_color(rgb(if running { CRT_GREEN } else { CRT_DIM }))
                    .child(pill),
            )
            .child(div().flex_1())
            .child(stat(
                "Pages",
                format!("{} / {}", scan.pages_seen(), scan.pages()),
            ))
            .child(stat(count_label, count.to_string()))
            .child(
                div()
                    .text_color(rgb(CRT_DIM))
                    .child(mmss(scan.elapsed_secs())),
            )
            .child(button);

        // The agent's page, fit to its shape inside the frame, with its colour around it.
        let color = rgb(agent.map_or(CRT_EDGE, |agent| agent_color(agent.number)));
        let frame = self.tabs[self.active].frame.clone();
        let shape = self
            .scan_view_tab()
            .and_then(|id| self.engine.size(id))
            .map_or((0, 0), |size| (size.width, size.height));
        let live = canvas(
            |_, _, _| {},
            move |bounds, _, window, _| {
                let area = fit_inside(bounds, shape.0, shape.1);
                match frame {
                    Some(PageFrame::Image(image)) => {
                        let _ = window.paint_image(
                            area,
                            area,
                            gpui::Corners::default(),
                            image,
                            0,
                            false,
                        );
                    }
                    #[cfg(target_os = "macos")]
                    Some(PageFrame::Surface(surface)) => window.paint_surface(area, surface),
                    None => {}
                }
            },
        )
        .size_full();
        let label = match agent {
            Some(agent) => div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .px(px(5.0))
                        .rounded(px(3.0))
                        .bg(color)
                        .text_color(rgb(CRT_BG))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(format!("A{}", agent.number)),
                )
                .child(
                    div()
                        .text_color(color)
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(format!("AGENT {}", agent.number)),
                )
                .child(
                    div()
                        .flex_1()
                        .truncate()
                        .text_color(rgb(CRT_FG))
                        .child(path_of(&agent.page)),
                )
                .child(div().text_color(rgb(CRT_DIM)).child(format!(
                    "watching agent {} of {}",
                    agent.number,
                    agents.len()
                ))),
            None => div()
                .text_color(rgb(CRT_DIM))
                .child("No agent has a page yet"),
        };
        let action = agent.map(|agent| {
            let bar = agent.cap.map(|cap| {
                let done = (f32::from(agent.actions) / f32::from(cap.max(1))).min(1.0);
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .w(px(120.0))
                            .h(px(4.0))
                            .rounded(px(2.0))
                            .bg(rgb(CRT_EDGE))
                            .child(div().h_full().w(relative(done)).rounded(px(2.0)).bg(color)),
                    )
                    .child(
                        div()
                            .text_color(rgb(CRT_DIM))
                            .child(format!("{} / {cap}", agent.actions)),
                    )
            });
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(div().text_color(color).child("❯"))
                .child(
                    div()
                        .flex_1()
                        .truncate()
                        .text_color(rgb(CRT_FG))
                        .child(agent.action.clone().unwrap_or_else(|| "Waiting".to_owned())),
                )
                .children(bar)
        });
        let centre = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .gap(px(8.0))
            .p(px(12.0))
            .child(label)
            .child(
                div()
                    .id("scan-view-live")
                    .flex_1()
                    .min_h_0()
                    .border_1()
                    .border_color(color)
                    .rounded(px(4.0))
                    .bg(rgb(CRT_PANEL))
                    .overflow_hidden()
                    .child(live),
            )
            .children(action);

        let log = div()
            .id("scan-view-log")
            .h(px(150.0))
            .flex_none()
            .overflow_y_scroll()
            .track_scroll(&self.redteam_log_scroll)
            .on_scroll(cx.listener(|this, event: &ScrollEvent, window, _| {
                let dy = f32::from(event.delta.pixel_delta(window.line_height()).y);
                this.redteam_log_stick = crate::app::stick_after_scroll(
                    this.redteam_log_scroll.offset().y.into(),
                    this.redteam_log_scroll.max_offset().y.into(),
                    dy,
                    this.redteam_log_stick,
                );
            }))
            .px(px(12.0))
            .py(px(8.0))
            .border_t_1()
            .border_color(rgb(CRT_EDGE))
            .bg(rgb(CRT_PANEL))
            .text_size(px(11.0))
            .flex()
            .flex_col()
            .gap(px(2.0))
            .child(
                div()
                    .text_color(rgb(CRT_DIM))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("LOG"),
            )
            .children(log_rows(scan));

        div()
            .id("scan-page")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .w_full()
            .bg(rgb(CRT_BG))
            .font_family(MONO)
            .text_size(px(12.0))
            .child(header)
            .child(centre)
            .child(log)
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area(x: f32, y: f32, w: f32, h: f32) -> Bounds<Pixels> {
        Bounds::new(point(px(x), px(y)), size(px(w), px(h)))
    }

    #[test]
    fn a_wide_page_fills_the_width_and_sits_in_the_middle() {
        assert_eq!(
            fit_inside(area(0.0, 0.0, 400.0, 400.0), 800, 400),
            area(0.0, 100.0, 400.0, 200.0)
        );
    }

    #[test]
    fn a_tall_page_fills_the_height_and_sits_in_the_middle() {
        assert_eq!(
            fit_inside(area(10.0, 0.0, 400.0, 200.0), 300, 600),
            area(160.0, 0.0, 100.0, 200.0)
        );
    }

    #[test]
    fn a_page_of_no_size_takes_the_whole_box() {
        let whole = area(0.0, 0.0, 50.0, 50.0);
        assert_eq!(fit_inside(whole, 0, 0), whole);
    }

    #[test]
    fn agents_take_green_blue_and_amber_in_turn() {
        assert_eq!(
            [1, 2, 3, 4].map(agent_color),
            [CRT_GREEN, CRT_INFO, 0xe0_a3_3e, CRT_GREEN]
        );
    }

    #[test]
    fn the_view_names_a_page_by_its_path_and_query() {
        assert_eq!(
            (path_of("https://a.test/my/pool?q=1"), path_of("not a url")),
            ("/my/pool?q=1".to_owned(), "not a url".to_owned())
        );
    }
}
