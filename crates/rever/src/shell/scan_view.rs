//! The scan tab's page: what a running or finished scan does, drawn by the app. A
//! header with the target and the counts, the page of one agent large and live, and
//! the scan log under it. The page is shown only: no input reaches it from here.

use std::ops::Range;
use std::time::{Duration, Instant};

use gpui::{
    AnyElement, BorderStyle, Bounds, ClickEvent, Context, DragMoveEvent, FontWeight, Hsla, Pixels,
    ScrollEvent, TextAlign, TextRun, canvas, div, point, prelude::*, px, quad, relative, rgb, size,
    transparent_black, uniform_list,
};
use rever_tools_browser::action_marks::{ActionMark, MarkKind};

use super::redteam::{
    CRT_BG, CRT_DIM, CRT_EDGE, CRT_FG, CRT_GREEN, CRT_HOVER, CRT_INFO, CRT_PANEL, CRT_PANEL_2,
    CRT_VULN, MONO, mmss,
};
use crate::app::{Browser, PageFrame};
use crate::scan::{
    Activity, ActivityTag, FRUITLESS_ACTIONS, ScanAgent, ScanPurpose, TabStatus, clean_line,
    shown_agent,
};

/// How long a mark shows over the live view. The cursor glides to its point first.
const MARK_LIFE: Duration = Duration::from_millis(1600);
const GLIDE: Duration = Duration::from_millis(250);
/// Marks the view keeps at most.
const MARK_CAP: usize = 16;

/// Where a scan worker acted on its tab, as the scan view marks it over the page.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ScanMark {
    /// The tab's `browser_tabs` index.
    pub tab: usize,
    pub kind: MarkKind,
    /// The element's box in the page's CSS pixels: left, top, width and height.
    pub rect: (f32, f32, f32, f32),
    /// The point acted on, in the page's CSS pixels.
    pub point: (f32, f32),
    /// Where the agent's cursor was before, for its glide.
    pub from: Option<(f32, f32)>,
    /// The action in plain words, masked and scrubbed.
    pub caption: String,
    pub at: Instant,
}

/// Add the marks the tools `taken` to the `kept` ones: those past their life go, and
/// the newest [`MARK_CAP`] stay. Typed text shows as dots unless the field has a
/// name that is no secret.
pub(crate) fn keep_marks(kept: &mut Vec<ScanMark>, taken: Vec<ActionMark>, now: Instant) {
    kept.retain(|mark| now.saturating_duration_since(mark.at) < MARK_LIFE);
    for mark in taken {
        let from = kept
            .iter()
            .rev()
            .find(|old| old.tab == mark.tab)
            .map(|old| old.point);
        let caption = match mark.kind {
            MarkKind::Click => format!("Click {}", mark.label),
            MarkKind::Type => format!("Type \"{}\"", mark.typed.as_deref().unwrap_or_default()),
        };
        let p = mark.point;
        kept.push(ScanMark {
            tab: mark.tab,
            kind: mark.kind,
            rect: (p.left as f32, p.top as f32, p.width as f32, p.height as f32),
            point: (p.x as f32, p.y as f32),
            from,
            caption: clean_line(&caption),
            at: now,
        });
    }
    let over = kept.len().saturating_sub(MARK_CAP);
    kept.drain(..over);
}

/// The box `rect` of a page `page` CSS pixels wide and high takes in `area`, the box
/// the page's picture fills.
fn page_box(area: Bounds<Pixels>, page: (f32, f32), rect: (f32, f32, f32, f32)) -> Bounds<Pixels> {
    let sx = f32::from(area.size.width) / page.0.max(1.0);
    let sy = f32::from(area.size.height) / page.1.max(1.0);
    Bounds::new(
        point(
            area.origin.x + px(rect.0 * sx),
            area.origin.y + px(rect.1 * sy),
        ),
        size(px(rect.2 * sx), px(rect.3 * sy)),
    )
}

/// The `marks` of the shown agent over its page of `shape` device pixels at `scale`,
/// in its `color`: the element's outline, a ring that widens and fades where it
/// clicked, and for the newest one its cursor, gliding from the last point, with
/// the action beside the element. Nothing reaches the page.
fn marks_over(marks: Vec<ScanMark>, shape: (u32, u32), scale: f32, color: u32) -> gpui::Canvas<()> {
    canvas(
        |_, _, _| {},
        move |bounds, _, window, cx| {
            let area = fit_inside(bounds, shape.0, shape.1);
            let page = (shape.0 as f32 / scale, shape.1 as f32 / scale);
            let now = Instant::now();
            let tint = |alpha: f32| Hsla {
                a: alpha,
                ..Hsla::from(rgb(color))
            };
            let newest = marks.len().saturating_sub(1);
            let mut alive = false;
            for (index, mark) in marks.iter().enumerate() {
                let age = now.saturating_duration_since(mark.at);
                if age >= MARK_LIFE {
                    continue;
                }
                alive = true;
                let fade = 1.0 - age.as_secs_f32() / MARK_LIFE.as_secs_f32();
                let element = page_box(area, page, mark.rect);
                window.paint_quad(quad(
                    element,
                    px(3.0),
                    transparent_black(),
                    px(2.0),
                    tint(fade),
                    BorderStyle::Solid,
                ));
                let at = page_box(area, page, (mark.point.0, mark.point.1, 0.0, 0.0)).origin;
                if mark.kind == MarkKind::Click {
                    let r = 6.0 + 16.0 * (1.0 - fade);
                    window.paint_quad(quad(
                        Bounds::new(
                            point(at.x - px(r), at.y - px(r)),
                            size(px(2.0 * r), px(2.0 * r)),
                        ),
                        px(r),
                        transparent_black(),
                        px(2.0),
                        tint(fade),
                        BorderStyle::Solid,
                    ));
                }
                if index != newest {
                    continue;
                }
                let glide = (age.as_secs_f32() / GLIDE.as_secs_f32()).min(1.0);
                let from = mark.from.map_or(at, |from| {
                    page_box(area, page, (from.0, from.1, 0.0, 0.0)).origin
                });
                let cursor = point(
                    from.x + (at.x - from.x) * glide,
                    from.y + (at.y - from.y) * glide,
                );
                window.paint_quad(quad(
                    Bounds::new(
                        point(cursor.x - px(6.0), cursor.y - px(6.0)),
                        size(px(12.0), px(12.0)),
                    ),
                    px(6.0),
                    tint(fade.max(0.4)),
                    px(2.0),
                    Hsla::white(),
                    BorderStyle::Solid,
                ));
                let run = TextRun {
                    len: mark.caption.len(),
                    font: window.text_style().font(),
                    color: Hsla::from(rgb(CRT_BG)),
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                };
                let line = window.text_system().shape_line(
                    mark.caption.clone().into(),
                    px(11.0),
                    &[run],
                    None,
                );
                let width = line.width + px(10.0);
                // Beside the element, or under it when the page has no room on its right.
                let origin = if element.right() + px(6.0) + width <= area.right() {
                    point(element.right() + px(6.0), element.origin.y)
                } else {
                    point(element.origin.x, element.bottom() + px(4.0))
                };
                window.paint_quad(quad(
                    Bounds::new(origin, size(width, px(16.0))),
                    px(3.0),
                    tint(fade.max(0.4)),
                    px(0.0),
                    transparent_black(),
                    BorderStyle::Solid,
                ));
                let _ = line.paint(
                    point(origin.x + px(5.0), origin.y + px(1.0)),
                    px(14.0),
                    TextAlign::Left,
                    None,
                    window,
                    cx,
                );
            }
            // The marks fade on their own: the view draws again until they are gone.
            if alive {
                window.request_animation_frame();
            }
        },
    )
    .size_full()
}

/// The activity log's share of the centre's height when the scan view opens.
pub(crate) const SCAN_LOG_SHARE: f32 = 0.45;

/// Marker for the drag of the handle between the live view and the activity log.
struct SplitDrag;

/// The log's share of a centre of `bounds` with the handle dragged to `y`: what lies
/// under the pointer, kept between 15% and 85% so neither part disappears.
fn log_share(y: f32, top: f32, height: f32) -> f32 {
    if height <= 0.0 {
        return SCAN_LOG_SHARE;
    }
    ((top + height - y) / height).clamp(0.15, 0.85)
}

/// The indices of the `lines` the log shows: all of them, or those of the `agent`.
fn shown_lines(lines: &std::collections::VecDeque<Activity>, agent: Option<u32>) -> Vec<usize> {
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| agent.is_none() || line.agent == agent)
        .map(|(index, _)| index)
        .collect()
}

/// The colour of a line's tag.
fn tag_color(tag: ActivityTag) -> u32 {
    match tag {
        ActivityTag::Phase | ActivityTag::Found => CRT_GREEN,
        ActivityTag::Agent | ActivityTag::Api => CRT_INFO,
        ActivityTag::Tool => CRT_FG,
        ActivityTag::Llm => 0xa7_8b_fa,
        ActivityTag::Claim => 0xe0_a3_3e,
        ActivityTag::Error => CRT_VULN,
    }
}

/// Agent colours in turn: green, blue, amber, violet, rose, teal, then again. Each
/// reads on the dark skin.
pub(super) fn agent_color(number: u32) -> u32 {
    const COLORS: [u32; 6] = [
        CRT_GREEN, CRT_INFO, 0xe0_a3_3e, 0xa7_8b_fa, 0xe0_6c_9f, 0x3f_b8_af,
    ];
    COLORS[(number.max(1) as usize - 1) % COLORS.len()]
}

/// How a page chip reads: its mark and colour, and whether it still waits (dashed).
/// A page an agent is on wears that agent's number and colour.
fn chip_look(status: TabStatus, agent: Option<u32>) -> (String, u32, bool) {
    match (status, agent) {
        (TabStatus::Done, _) => ("✓".to_owned(), CRT_GREEN, false),
        (TabStatus::Failed, _) => ("✕".to_owned(), CRT_VULN, false),
        (TabStatus::Inspecting, Some(number)) => (format!("A{number}"), agent_color(number), false),
        (TabStatus::Skipped, _) => ("skipped".to_owned(), CRT_DIM, false),
        (TabStatus::Inspecting | TabStatus::Opening, _) => (String::new(), CRT_DIM, true),
    }
}

/// A bar of the agent's page actions in a row that found no new endpoint, out of
/// the [`FRUITLESS_ACTIONS`] that end its worker, in `color`, with its action and
/// endpoint counts beside it. In a narrow card the counts wrap under the bar.
fn progress(agent: &ScanAgent, endpoints: u32, color: gpui::Rgba, width: f32) -> gpui::Div {
    let done = (f32::from(agent.fruitless) / f32::from(FRUITLESS_ACTIONS)).min(1.0);
    let count = |n: u32, word: &str| format!("{n} {word}{}", if n == 1 { "" } else { "s" });
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_x(px(8.0))
        .gap_y(px(4.0))
        .child(
            div()
                .w(px(width))
                .h(px(4.0))
                .rounded(px(2.0))
                .bg(rgb(CRT_EDGE))
                .child(div().h_full().w(relative(done)).rounded(px(2.0)).bg(color)),
        )
        // two pieces, so a narrow card breaks the sentence after "and" (text has no min-content width)
        .child(
            div()
                .text_color(rgb(CRT_DIM))
                .child(format!("{} and", count(u32::from(agent.actions), "action"))),
        )
        .child(
            div()
                .text_color(rgb(CRT_DIM))
                .child(count(endpoints, "endpoint")),
        )
}

/// A rail picture as a frame to draw.
#[cfg(target_os = "macos")]
fn thumb_frame(thumb: &crate::app::Thumb) -> PageFrame {
    PageFrame::Surface(thumb.clone())
}
#[cfg(not(target_os = "macos"))]
fn thumb_frame(thumb: &crate::app::Thumb) -> PageFrame {
    match *thumb {}
}

/// A page's frame drawn as it is, fit to its shape (`width`, `height`) in the box.
fn picture(frame: Option<PageFrame>, shape: (u32, u32)) -> gpui::Canvas<()> {
    canvas(
        |_, _, _| {},
        move |bounds, _, window, _| {
            let area = fit_inside(bounds, shape.0, shape.1);
            match frame {
                Some(PageFrame::Image(image)) => {
                    let _ =
                        window.paint_image(area, area, gpui::Corners::default(), image, 0, false);
                }
                #[cfg(target_os = "macos")]
                Some(PageFrame::Surface(surface)) => window.paint_surface(area, surface),
                None => {}
            }
        },
    )
    .size_full()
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
        // The start: the target tab is read for pages before any agent starts.
        let found = scan.pages_found().filter(|_| running);
        let pill = if found.is_some() {
            "Finding pages".to_owned()
        } else if running && working > 0 {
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
                match &found {
                    Some(found) => format!("{} found", found.len()),
                    None => crate::scan::pages_label(scan.pages_seen(), scan.pages()),
                },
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
        let live = picture(frame, shape);
        let marks = agent.map_or_else(Vec::new, |agent| {
            self.scan_marks
                .iter()
                .filter(|mark| mark.tab == agent.tab)
                .cloned()
                .collect()
        });
        let overlay = marks_over(
            marks,
            shape,
            self.engine.scale(),
            agent.map_or(CRT_EDGE, |agent| agent_color(agent.number)),
        );
        let label = match agent {
            Some(agent) if found.is_some() => div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .text_color(color)
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("TARGET TAB"),
                )
                .child(
                    div()
                        .flex_1()
                        .truncate()
                        .text_color(rgb(CRT_FG))
                        .child(path_of(&agent.page)),
                )
                .child(
                    div()
                        .text_color(rgb(CRT_DIM))
                        .child("Reading links. No clicks."),
                ),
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
        let action = agent.filter(|_| found.is_none()).map(|agent| {
            let bar = agent
                .endpoints
                .map(|endpoints| progress(agent, endpoints, color, 120.0));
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
                    .relative()
                    .child(live)
                    .child(div().absolute().inset_0().child(overlay)),
            )
            .children(action);

        let log = self.activity_log(scan, cx);
        let (full, share) = (self.scan_log_full, self.scan_log_share);
        let handle = div()
            .id("scan-log-handle")
            .h(px(5.0))
            .flex_none()
            .bg(rgb(CRT_EDGE))
            .cursor_ns_resize()
            .hover(|style| style.bg(rgb(CRT_GREEN)))
            .on_drag(SplitDrag, |_, _, _, cx| cx.new(|_| gpui::Empty));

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
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .child(
                        div()
                            .id("scan-split")
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .on_drag_move(cx.listener(
                                |this, event: &DragMoveEvent<SplitDrag>, _, cx| {
                                    this.scan_log_share = log_share(
                                        f32::from(event.event.position.y),
                                        f32::from(event.bounds.origin.y),
                                        f32::from(event.bounds.size.height),
                                    );
                                    cx.notify();
                                },
                            ))
                            .when(!full, |split| split.child(centre).child(handle))
                            .child(if full {
                                log.flex_1()
                            } else {
                                log.flex_none().h(relative(share))
                            }),
                    )
                    .child(match found {
                        Some(found) => start_rail(
                            &found,
                            starting(found.len(), scan.agent_slots(), scan.explores()),
                        ),
                        None => self.scan_rail(scan, agents, agent.map(|agent| agent.number), cx),
                    }),
            )
            .into_any_element()
    }
}

impl Browser {
    /// The activity log under the live view: a header with its agent filter and its
    /// size toggle, then one line per event with the newest at the bottom. Only the
    /// lines in view are built.
    fn activity_log(
        &self,
        scan: &crate::scan::ScanRun,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let shown = shown_lines(scan.activity.lines(), self.scan_log_agent);
        let count = shown.len();
        let hover = rgb(CRT_HOVER);
        let filter = self.scan_log_agent.map(|agent| {
            div()
                .id("scan-log-filter")
                .px(px(6.0))
                .rounded(px(3.0))
                .bg(rgb(agent_color(agent)))
                .text_color(rgb(CRT_BG))
                .font_weight(FontWeight::SEMIBOLD)
                .cursor_pointer()
                .child(format!("A{agent} only (show all)"))
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.scan_log_agent = None;
                    cx.notify();
                }))
        });
        let toggle = div()
            .id("scan-log-size")
            .px(px(8.0))
            .rounded(px(3.0))
            .border_1()
            .border_color(rgb(CRT_EDGE))
            .text_color(rgb(CRT_DIM))
            .cursor_pointer()
            .hover(move |style| style.bg(hover))
            .child(if self.scan_log_full {
                "Show live view"
            } else {
                "Full log"
            })
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                this.scan_log_full = !this.scan_log_full;
                cx.notify();
            }));
        let header = div()
            .flex()
            .flex_none()
            .items_center()
            .gap(px(8.0))
            .px(px(12.0))
            .py(px(4.0))
            .child(
                div()
                    .text_color(rgb(CRT_DIM))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("ACTIVITY"),
            )
            .children(filter)
            .child(div().flex_1())
            .child(toggle);
        let rows = uniform_list(
            "scan-activity",
            count,
            cx.processor(move |this, range: Range<usize>, _, cx| {
                let Some(scan) = this.scan.as_ref() else {
                    return Vec::new();
                };
                let lines = scan.activity.lines();
                range
                    .filter_map(|row| {
                        let index = *shown.get(row)?;
                        Some(activity_row(index, lines.get(index)?, cx))
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .flex_1()
        .min_h_0()
        .w_full()
        .track_scroll(&self.scan_activity_scroll)
        // The user's own scroll latches following off (any upward move) or back on
        // (reaching the bottom): the pump only pins while it is on.
        .on_scroll(cx.listener(|this, event: &ScrollEvent, window, _| {
            let dy = f32::from(event.delta.pixel_delta(window.line_height()).y);
            let base = this.scan_activity_scroll.0.borrow().base_handle.clone();
            this.scan_activity_stick = crate::app::stick_after_scroll(
                base.offset().y.into(),
                base.max_offset().y.into(),
                dy,
                this.scan_activity_stick,
            );
        }));
        div()
            .id("scan-view-log")
            .flex()
            .flex_col()
            .min_h_0()
            .py(px(4.0))
            .bg(rgb(CRT_PANEL))
            .text_size(px(11.0))
            .child(header)
            .when(count == 0, |log| {
                log.child(
                    div()
                        .px(px(12.0))
                        .text_color(rgb(CRT_DIM))
                        .child("No activity yet"),
                )
            })
            .child(rows)
    }
}

/// One line of the activity log, on one row: time, tag, agent and text. The text
/// is the scan's own, already scrubbed, shown as plain text. A click on the agent
/// shows that agent's lines alone.
fn activity_row(index: usize, line: &Activity, cx: &mut Context<Browser>) -> AnyElement {
    div()
        .flex()
        .items_center()
        .gap(px(6.0))
        .h(px(17.0))
        .px(px(12.0))
        .whitespace_nowrap()
        .overflow_hidden()
        .child(
            div()
                .flex_none()
                .text_color(rgb(CRT_DIM))
                .child(mmss(line.at)),
        )
        .child(
            div()
                .flex_none()
                .w(px(56.0))
                .text_color(rgb(tag_color(line.tag)))
                .child(line.tag.label()),
        )
        .when_some(line.agent, |row, agent| {
            row.child(
                div()
                    .id(("scan-log-agent", index))
                    .flex_none()
                    .w(px(24.0))
                    .text_color(rgb(agent_color(agent)))
                    .font_weight(FontWeight::SEMIBOLD)
                    .cursor_pointer()
                    .child(format!("A{agent}"))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.scan_log_agent = Some(agent);
                        cx.notify();
                    })),
            )
        })
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_color(rgb(CRT_FG))
                .child(line.text.clone()),
        )
        .into_any_element()
}

/// How many pages of the `found` ones get a tab when the scan starts: an exploring
/// scan runs one worker per tab up to its `slots`, a watching one opens every page.
/// The rail shows that many cards to come and no more.
fn starting(found: usize, slots: usize, explores: bool) -> usize {
    if explores { found.min(slots) } else { found }
}

/// A rail heading.
fn heading(text: &'static str) -> gpui::Div {
    div()
        .text_size(px(11.0))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(rgb(CRT_DIM))
        .child(text)
}

/// The rail's frame: a fixed column right of the view that scrolls on its own.
fn rail() -> gpui::Stateful<gpui::Div> {
    div()
        .id("scan-rail")
        .w(px(280.0))
        .flex_none()
        .flex()
        .flex_col()
        .gap(px(8.0))
        .p(px(12.0))
        .border_l_1()
        .border_color(rgb(CRT_EDGE))
        .overflow_y_scroll()
}

/// The rail while the target is read: an empty card per agent to come, then the
/// pages found so far with the agent each goes to.
fn start_rail(found: &[String], starts: usize) -> gpui::Stateful<gpui::Div> {
    // Numbers are given in the order the tabs answer, so none is promised here.
    let empty = (0..starts).map(|_| {
        div()
            .flex()
            .items_center()
            .gap(px(6.0))
            .p(px(8.0))
            .rounded(px(5.0))
            .border_1()
            .border_dashed()
            .border_color(rgb(CRT_EDGE))
            .child(div().text_color(rgb(CRT_DIM)).child("Waiting for pages"))
    });
    let rows = found.iter().enumerate().map(|(index, page)| {
        div()
            .flex()
            .items_center()
            .gap(px(6.0))
            .child(
                div()
                    .flex_1()
                    .truncate()
                    .text_color(rgb(CRT_FG))
                    .child(path_of(page)),
            )
            .child(if index < starts {
                div().text_color(rgb(CRT_GREEN)).child("starts")
            } else {
                div().text_color(rgb(CRT_DIM)).child("waiting")
            })
    });
    rail()
        .child(heading("AGENTS"))
        .children(empty)
        .child(heading("PAGES FOUND"))
        .children(rows)
        .child(
            div()
                .text_size(px(11.0))
                .text_color(rgb(CRT_DIM))
                .child("The first pages start together. The rest wait in the queue."),
        )
}

impl Browser {
    /// The right rail: a card per agent, the picked one ringed in its colour, then
    /// the scan's pages as chips.
    fn scan_rail(
        &self,
        scan: &crate::scan::ScanRun,
        agents: &[ScanAgent],
        shown: Option<u32>,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let hover = rgb(CRT_HOVER);
        let cards = agents.iter().map(|agent| {
            let number = agent.number;
            let color = rgb(agent_color(number));
            // The shown agent's picture is the view's own frame: no second one is taken.
            let tab = self.scan_agent_tab(agent.tab);
            let frame = if shown == Some(number) {
                self.tabs[self.active].frame.clone()
            } else {
                self.scan_thumbs
                    .iter()
                    .find(|(id, _)| Some(*id) == tab)
                    .map(|(_, thumb)| thumb_frame(thumb))
            };
            let shape = tab
                .and_then(|id| self.engine.size(id))
                .map_or((0, 0), |size| (size.width, size.height));
            let thumb = div()
                .w(px(84.0))
                .h(px(52.0))
                .flex_none()
                .rounded(px(3.0))
                .bg(rgb(CRT_BG))
                .overflow_hidden()
                .child(picture(frame, shape));
            div()
                .id(("scan-agent", number as usize))
                .flex()
                .gap(px(8.0))
                .p(px(8.0))
                .rounded(px(5.0))
                .border_1()
                .border_color(if shown == Some(number) {
                    color
                } else {
                    rgb(CRT_EDGE)
                })
                .bg(rgb(CRT_PANEL))
                .cursor_pointer()
                .hover(move |s| s.bg(hover))
                .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                    this.pick_scan_agent(number, window, cx);
                }))
                .child(thumb)
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .flex_1()
                        .min_w_0()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .px(px(4.0))
                                        .rounded(px(3.0))
                                        .bg(color)
                                        .text_color(rgb(CRT_BG))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(format!("A{number}")),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .truncate()
                                        .text_color(rgb(CRT_FG))
                                        .child(path_of(&agent.page)),
                                ),
                        )
                        .child(
                            div()
                                .truncate()
                                .text_color(rgb(if agent.working { CRT_FG } else { CRT_DIM }))
                                .child(match &agent.action {
                                    Some(action) => format!("❯ {action}"),
                                    None if agent.working => "❯ Starting".to_owned(),
                                    None => "Waiting".to_owned(),
                                }),
                        )
                        .children(
                            agent
                                .endpoints
                                .map(|endpoints| progress(agent, endpoints, color, 80.0)),
                        ),
                )
        });
        let chips = scan.tabs.iter().map(|page| {
            let on = agents
                .iter()
                .find(|agent| agent.working && agent.page == page.url)
                .map(|agent| agent.number);
            let (mark, color, waiting) = chip_look(page.status, on);
            div()
                .flex()
                .items_center()
                .gap(px(4.0))
                .max_w(px(200.0))
                .px(px(6.0))
                .py(px(1.0))
                .rounded(px(4.0))
                .border_1()
                .border_color(rgb(if waiting { CRT_DIM } else { color }))
                .when(waiting, |chip| chip.border_dashed())
                .text_size(px(11.0))
                .when(!mark.is_empty(), |chip| {
                    chip.child(div().flex_none().text_color(rgb(color)).child(mark))
                })
                .child(
                    div()
                        .truncate()
                        .text_color(rgb(if waiting { CRT_DIM } else { CRT_FG }))
                        .child(path_of(&page.url)),
                )
        });
        rail()
            .child(heading("AGENTS"))
            .children(cards)
            .child(heading("PAGES"))
            .child(div().flex().flex_wrap().gap(px(4.0)).children(chips))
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

    fn action(tab: usize, kind: MarkKind, label: &str, typed: Option<&str>) -> ActionMark {
        ActionMark {
            tab,
            kind,
            point: rever_tools_browser::action_marks::RefPoint {
                x: 100.0,
                y: 50.0,
                left: 80.0,
                top: 40.0,
                width: 40.0,
                height: 20.0,
            },
            label: label.to_owned(),
            typed: typed.map(str::to_owned),
        }
    }

    #[test]
    fn a_mark_lands_on_its_element_in_the_letterboxed_picture() {
        // A 1280 by 800 page at scale 2, in a box twice as wide as it is high: the
        // picture is 800 by 500, 100 from the left.
        let bounds = Bounds::new(point(px(0.0), px(0.0)), size(px(1000.0), px(500.0)));
        let area = fit_inside(bounds, 2560, 1600);
        let placed = page_box(area, (1280.0, 800.0), (640.0, 400.0, 100.0, 50.0));
        assert_eq!(
            placed,
            Bounds::new(point(px(500.0), px(250.0)), size(px(62.5), px(31.25)))
        );
    }

    #[test]
    fn a_mark_caption_names_the_action_with_the_text_the_mark_holds() {
        let mut marks = Vec::new();
        keep_marks(
            &mut marks,
            vec![
                action(1, MarkKind::Type, "searchbox \"Search\"", Some("red shoes")),
                action(1, MarkKind::Type, "textbox \"Password\"", Some("••••••••")),
                action(1, MarkKind::Click, "button \"Save draft\"", None),
            ],
            Instant::now(),
        );
        let captions: Vec<&str> = marks.iter().map(|mark| mark.caption.as_str()).collect();
        assert_eq!(
            captions,
            [
                "Type \"red shoes\"",
                "Type \"••••••••\"",
                "Click button \"Save draft\"",
            ]
        );
    }

    #[test]
    fn marks_expire_on_their_own_and_the_cursor_glides_from_the_last_point() {
        let start = Instant::now();
        let mut marks = Vec::new();
        keep_marks(
            &mut marks,
            vec![action(1, MarkKind::Click, "button", None)],
            start,
        );
        keep_marks(
            &mut marks,
            vec![action(1, MarkKind::Click, "link", None)],
            start,
        );
        assert_eq!(marks[1].from, Some((100.0, 50.0)));
        keep_marks(&mut marks, Vec::new(), start + MARK_LIFE);
        assert!(marks.is_empty());
        let many = (0..MARK_CAP + 4)
            .map(|tab| action(tab, MarkKind::Click, "button", None))
            .collect();
        keep_marks(&mut marks, many, start);
        assert_eq!((marks.len(), marks[0].tab), (MARK_CAP, 4));
    }

    #[test]
    fn the_log_takes_what_lies_under_the_dragged_handle_within_bounds() {
        assert_eq!(log_share(550.0, 100.0, 1000.0), 0.55);
        assert_eq!(log_share(1090.0, 100.0, 1000.0), 0.15);
        assert_eq!(log_share(0.0, 100.0, 1000.0), 0.85);
        assert_eq!(log_share(10.0, 0.0, 0.0), SCAN_LOG_SHARE);
    }

    #[test]
    fn an_agent_filter_shows_that_agents_lines_alone() {
        let line = |agent: Option<u32>| Activity {
            at: 0,
            tag: ActivityTag::Tool,
            agent,
            text: String::new(),
        };
        let lines: std::collections::VecDeque<Activity> =
            [line(Some(1)), line(None), line(Some(2)), line(Some(1))].into();
        assert_eq!(
            (shown_lines(&lines, None), shown_lines(&lines, Some(1))),
            (vec![0, 1, 2, 3], vec![0, 3])
        );
    }

    #[test]
    fn agents_past_the_third_take_colours_of_their_own_then_repeat() {
        assert_eq!(
            [1, 4, 5, 6, 7].map(agent_color),
            [CRT_GREEN, 0xa7_8b_fa, 0xe0_6c_9f, 0x3f_b8_af, CRT_GREEN]
        );
    }

    #[test]
    fn the_view_names_a_page_by_its_path_and_query() {
        assert_eq!(
            (path_of("https://a.test/my/pool?q=1"), path_of("not a url")),
            ("/my/pool?q=1".to_owned(), "not a url".to_owned())
        );
    }

    #[test]
    fn a_page_chip_reads_as_done_failed_skipped_waiting_or_its_agent() {
        assert_eq!(
            [
                chip_look(TabStatus::Done, None),
                chip_look(TabStatus::Failed, None),
                chip_look(TabStatus::Inspecting, Some(3)),
                chip_look(TabStatus::Skipped, None),
                chip_look(TabStatus::Opening, None),
            ],
            [
                ("✓".to_owned(), CRT_GREEN, false),
                ("✕".to_owned(), CRT_VULN, false),
                ("A3".to_owned(), 0xe0_a3_3e, false),
                ("skipped".to_owned(), CRT_DIM, false),
                (String::new(), CRT_DIM, true),
            ]
        );
    }

    #[test]
    fn an_exploring_scan_starts_one_tab_per_worker_at_most() {
        assert_eq!((starting(6, 3, true), starting(2, 3, true)), (3, 2));
    }

    #[test]
    fn a_site_with_no_links_starts_one_tab_only() {
        assert_eq!(starting(1, 3, true), 1);
    }

    #[test]
    fn a_watching_scan_opens_a_tab_for_every_page_found() {
        assert_eq!(starting(5, 3, false), 5);
    }
}
