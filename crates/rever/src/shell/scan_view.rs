//! The scan tab's page: what a running or finished scan does, drawn by the app. A
//! header with the target and the counts, the page of one agent large and live, and
//! the scan log under it. The page is shown only: no input reaches it from here.

use std::cell::{Cell, RefCell};
use std::ops::Range;
use std::time::{Duration, Instant};

use gpui::{
    AnyElement, BorderStyle, Bounds, ClickEvent, Context, DragMoveEvent, FontWeight, Hsla, Pixels,
    ScrollEvent, TextAlign, TextRun, canvas, div, point, prelude::*, px, quad, relative, rgb, size,
    transparent_black, uniform_list,
};
use rever_core::traffic::{HELD, status_text};
use rever_tools_browser::action_marks::{ActionMark, MarkKind};
use rever_ui_kit::i18n::Lang;

use super::redteam::{
    CRT_BG, CRT_DIM, CRT_EDGE, CRT_FG, CRT_GREEN, CRT_HOVER, CRT_INFO, CRT_PANEL, CRT_PANEL_2,
    CRT_VULN, MONO, mmss,
};
use crate::app::{Browser, PageFrame};
use crate::scan::{
    Activity, ActivityTag, FRUITLESS_ACTIONS, ScanAgent, ScanPurpose, TabStatus, clean_line,
    shown_agent,
};

/// The chip and trail fade, but each agent keeps its last destination across pages.
const MARK_LIFE: Duration = Duration::from_millis(1600);
const GLIDE: Duration = Duration::from_millis(480);
const MARK_CAP: usize = 16;

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ScanMark {
    tab: usize,
    kind: MarkKind,
    rect: (f32, f32, f32, f32),
    // CSS coordinates. A scroll before the first target uses the picture's centre.
    point: (f32, f32),
    from: Option<(f32, f32)>,
    caption: gpui::SharedString,
    at: Instant,
}

fn glide(age: Duration) -> f32 {
    1.0 - (1.0 - (age.as_secs_f32() / GLIDE.as_secs_f32()).min(1.0)).powi(3)
}

impl ScanMark {
    fn press_and_ripple(&self, now: Instant) -> Option<(f32, f32)> {
        match self.kind {
            MarkKind::Click | MarkKind::Type | MarkKind::Page => {
                arrival(now.saturating_duration_since(self.at))
            }
            MarkKind::ScrollUp | MarkKind::ScrollDown => None,
        }
    }

    fn position(&self, now: Instant) -> (f32, f32) {
        let (x, y) = self.point;
        let (a, b) = self.from.unwrap_or((x, y));
        let t = glide(now.saturating_duration_since(self.at));
        (a + (x - a) * t, b + (y - b) * t)
    }
}

fn watched_mark(marks: &[ScanMark], tab: usize) -> Option<&ScanMark> {
    marks.iter().find(|mark| mark.tab == tab)
}

pub(crate) fn keep_marks(kept: &mut Vec<ScanMark>, taken: Vec<ActionMark>, now: Instant) {
    for mark in taken {
        // Navigation invalidates the element, not the pointer's motion or arrival.
        if mark.kind == MarkKind::Page {
            if let Some(old) = kept.iter_mut().find(|old| old.tab == mark.tab) {
                if matches!(old.kind, MarkKind::ScrollUp | MarkKind::ScrollDown) {
                    old.at = now - MARK_LIFE;
                }
                old.kind = MarkKind::Page;
                old.caption = "".into();
                old.rect = (0., 0., 0., 0.);
            }
            continue;
        }
        let old = watched_mark(kept, mark.tab);
        // Measuring a target can scroll it into view before the next snapshot.
        if matches!(mark.kind, MarkKind::ScrollUp | MarkKind::ScrollDown)
            && old.is_some_and(|old| {
                matches!(old.kind, MarkKind::Click | MarkKind::Type | MarkKind::Page)
                    && now.saturating_duration_since(old.at) < MARK_LIFE
            })
        {
            continue;
        }
        let from = old.map(|old| old.position(now));
        kept.retain(|old| old.tab != mark.tab);
        let p = mark.point;
        let target = (p.x as f32, p.y as f32);
        let point = if matches!(mark.kind, MarkKind::ScrollUp | MarkKind::ScrollDown) {
            from.unwrap_or(target)
        } else {
            target
        };
        kept.push(ScanMark {
            tab: mark.tab,
            kind: mark.kind,
            rect: (p.left as f32, p.top as f32, p.width as f32, p.height as f32),
            point,
            from,
            caption: clean_line(&mark.caption()).into(),
            at: now,
        });
    }
    let over = kept.len().saturating_sub(MARK_CAP);
    kept.drain(..over);
}

/// Cursor scale and ripple progress during the 650 ms after landing.
fn arrival(age: Duration) -> Option<(f32, f32)> {
    let elapsed = age.checked_sub(GLIDE)?;
    if elapsed >= Duration::from_millis(650) {
        return None;
    }
    let t = elapsed.as_secs_f32();
    let press = (std::f32::consts::PI * (t / 0.25).min(1.0)).sin();
    Some((1.0 - 0.2 * press, t / 0.65))
}

fn breath(age: Duration) -> f32 {
    let idle = age.saturating_sub(MARK_LIFE).as_secs_f32();
    0.5 - 0.5 * (std::f32::consts::TAU * idle / 1.2).cos()
}

fn chip_alpha(age: Duration) -> f32 {
    (MARK_LIFE.saturating_sub(age).as_secs_f32() / 0.2).min(1.0)
}

fn bracket_alpha(age: Duration) -> f32 {
    0.35 + 0.65 * chip_alpha(age)
}

fn trail_alpha(age: Duration) -> f32 {
    0.8 * MARK_LIFE.saturating_sub(age).as_secs_f32() / MARK_LIFE.as_secs_f32()
}

fn frame_delay(
    running: bool,
    visible: bool,
    active: bool,
    age: Option<Duration>,
) -> Option<Duration> {
    if !running || !visible {
        None
    } else if age.is_some_and(|age| age < MARK_LIFE) {
        Some(Duration::ZERO)
    } else {
        active.then_some(Duration::from_millis(if age.is_some() { 60 } else { 275 }))
    }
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

// The timer belongs to the painted canvas. Dropping it (hidden tab, full log,
// pause or end) cancels its one outstanding wake, even if another view redraws.
fn schedule_frame(
    age: Option<Duration>,
    tab: usize,
    window: &mut gpui::Window,
    cx: &mut gpui::App,
    running: impl Fn(&gpui::App) -> bool + 'static,
) {
    let Some(delay) = frame_delay(
        running(cx),
        window.is_visible(),
        window.is_window_active(),
        age,
    ) else {
        return;
    };
    if delay.is_zero() {
        let view = window.current_view();
        window.on_next_frame(move |window, cx| {
            if window.is_visible() && running(cx) {
                cx.notify(view);
            }
        });
        return;
    }
    let wake = window.use_keyed_state(("scan-cursor", tab), cx, |_, _| None::<gpui::Task<()>>);
    wake.update(cx, |task, cx| {
        if task.is_none() {
            *task = Some(cx.spawn_in(window, async move |wake, cx| {
                cx.background_executor().timer(delay).await;
                let _ = wake.update_in(cx, |task, window, cx| {
                    *task = None;
                    if window.is_visible() && window.is_window_active() && running(cx) {
                        cx.notify();
                    }
                });
            }));
        }
    });
}

fn tint(color: u32, alpha: f32) -> Hsla {
    Hsla {
        a: alpha,
        ..Hsla::from(rgb(color))
    }
}

fn paint_arrow(window: &mut gpui::Window, tip: gpui::Point<Pixels>, scale: f32, alpha: f32) {
    for (mut path, color) in [
        (gpui::PathBuilder::fill(), CRT_GREEN),
        (gpui::PathBuilder::stroke(px(1.3)), CRT_BG),
    ] {
        path.move_to(tip);
        for (x, y) in [
            (0., 15.),
            (4.2, 11.4),
            (7., 17.7),
            (9.5, 16.6),
            (6.7, 10.4),
            (12.3, 10.),
        ] {
            path.line_to(point(tip.x + px(x * scale), tip.y + px(y * scale)));
        }
        path.close();
        if let Ok(path) = path.build() {
            window.paint_path(path, tint(color, alpha));
        }
    }
}

fn paint_chip(
    window: &mut gpui::Window,
    cx: &mut gpui::App,
    area: Bounds<Pixels>,
    at: gpui::Point<Pixels>,
    caption: gpui::SharedString,
    alpha: f32,
) {
    let run = TextRun {
        len: caption.len(),
        font: window.text_style().font(),
        color: tint(CRT_BG, alpha),
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    let line = window
        .text_system()
        .shape_line(caption, px(11.), &[run], None);
    let width = line.width + px(10.);
    let origin = point(
        at.x.min(area.right() - width).max(area.left()),
        at.y.min(area.bottom() - px(18.)).max(area.top()),
    );
    window.paint_quad(quad(
        Bounds::new(origin, size(width, px(18.))),
        px(3.),
        tint(CRT_GREEN, alpha),
        px(0.),
        transparent_black(),
        BorderStyle::Solid,
    ));
    let _ = line.paint(
        point(origin.x + px(5.), origin.y + px(2.)),
        px(14.),
        TextAlign::Left,
        None,
        window,
        cx,
    );
}

fn paint_mark(
    window: &mut gpui::Window,
    cx: &mut gpui::App,
    mark: &ScanMark,
    area: Bounds<Pixels>,
    page: (f32, f32),
    now: Instant,
    live: bool,
) {
    let age = now.saturating_duration_since(mark.at);
    let secs = age.as_secs_f32();
    let map = |(x, y)| page_box(area, page, (x, y, 0., 0.)).origin;
    let mut cursor = map(mark.position(now));
    let alpha = chip_alpha(age);
    let mut press = 1.;
    let chip = match mark.kind {
        MarkKind::Page => cursor,
        MarkKind::ScrollUp | MarkKind::ScrollDown => {
            let sign = if mark.kind == MarkKind::ScrollDown {
                1.
            } else {
                -1.
            };
            if secs < 0.9 {
                let t = secs / 0.9;
                let mut path = gpui::PathBuilder::stroke(px(2.));
                let x = (cursor.x + px(22.)).min(area.right() - px(7.));
                for i in 0..3 {
                    let y = cursor.y + px(sign * (32. * t - 14. + i as f32 * 7.));
                    path.move_to(point(x - px(5.), y));
                    path.line_to(point(x, y + px(sign * 4.)));
                    path.line_to(point(x + px(5.), y));
                }
                if let Ok(path) = path.build() {
                    window.paint_path(path, tint(CRT_GREEN, (1. - t).min(t * 4.)));
                }
            }
            point(cursor.x + px(34.), cursor.y - px(10.))
        }
        MarkKind::Click | MarkKind::Type => {
            if age < MARK_LIFE
                && let Some(from) = mark.from
            {
                let (a, b) = (map(from), map(mark.point));
                let (dx, dy) = (f32::from(b.x - a.x), f32::from(b.y - a.y));
                let count = (dx.hypot(dy) / 8.).min(256.) as usize;
                for i in 0..count {
                    let t = i as f32 / count as f32;
                    let dot = point(a.x + px(dx * t - 1.), a.y + px(dy * t - 1.));
                    window.paint_quad(gpui::fill(
                        Bounds::new(dot, size(px(2.), px(2.))),
                        tint(CRT_GREEN, trail_alpha(age)),
                    ));
                }
            }
            let target = page_box(area, page, mark.rect).dilate(px(16. - 13. * glide(age)));
            let green = tint(CRT_GREEN, bracket_alpha(age));
            let w = px(12.).min(target.size.width / 2.);
            let h = px(12.).min(target.size.height / 2.);
            for (x, vx) in [
                (target.left(), target.left()),
                (target.right() - w, target.right() - px(2.)),
            ] {
                for (y, hy) in [
                    (target.top(), target.top()),
                    (target.bottom() - h, target.bottom() - px(2.)),
                ] {
                    window.paint_quad(gpui::fill(
                        Bounds::new(point(x, hy), size(w, px(2.))),
                        green,
                    ));
                    window.paint_quad(gpui::fill(
                        Bounds::new(point(vx, y), size(px(2.), h)),
                        green,
                    ));
                }
            }
            let above = target.top() - px(22.);
            point(
                target.left(),
                if above < area.top() {
                    target.bottom() + px(4.)
                } else {
                    above
                },
            )
        }
    };
    if let Some((scale, t)) = mark.press_and_ripple(now) {
        press = scale;
        let r = px(6. + 32. * t * (2. - t));
        window.paint_quad(quad(
            Bounds::new(point(cursor.x - r, cursor.y - r), size(r * 2., r * 2.)),
            r,
            transparent_black(),
            px(2.),
            tint(CRT_GREEN, 1. - t),
            BorderStyle::Solid,
        ));
    }
    if alpha > 0. && !mark.caption.is_empty() {
        paint_chip(window, cx, area, chip, mark.caption.clone(), alpha);
    }
    let breath = if live && window.is_visible() && window.is_window_active() {
        breath(age)
    } else {
        0.
    };
    cursor.y += px(1.5 * breath);
    paint_arrow(window, cursor, press, 1. - 0.55 * breath);
}

const PASTE_LIFE: Duration = Duration::from_millis(900);

struct Paste {
    line: usize,
    start: Instant,
    image: std::sync::Weak<gpui::RenderImage>,
    // Republished only by rows actually painted, with the list's scroll mask.
    placement: Option<(Bounds<Pixels>, Bounds<Pixels>)>,
}

fn paste_frame(mut bounds: Bounds<Pixels>, age: Duration) -> (Bounds<Pixels>, f32, f32) {
    use rever_ui_chat::ui::cubic_bezier;
    if age >= PASTE_LIFE {
        return (bounds, 1., 0.);
    }
    let t = age.as_secs_f32();
    let progress = if age.is_zero() {
        0.
    } else if t >= 0.22 {
        1.
    } else {
        cubic_bezier(t / 0.22, 0.2, 0.9, 0.3, 1.2)
    };
    let remaining = 1. - progress;
    // Grow down from the top edge. 4% of 110px plus the 2px border
    // fits the bottom margin without moving either neighbouring line.
    let extra = bounds.size.map(|length| length * (0.04 * remaining));
    bounds.origin.x -= extra.width / 2.;
    bounds.size.width += extra.width;
    bounds.size.height += extra.height;
    let glow = if age.is_zero() {
        1.
    } else {
        1. - cubic_bezier(t / 0.9, 0., 0., 0.58, 1.)
    };
    (bounds, progress.clamp(0., 1.), glow)
}

fn paint_paste(
    window: &mut gpui::Window,
    bounds: Bounds<Pixels>,
    image: std::sync::Arc<gpui::RenderImage>,
    age: Duration,
) {
    let (bounds, opacity, glow) = paste_frame(bounds, age);
    let corners = gpui::Corners::all(px(3.));
    if glow > 0. {
        let shadow =
            gpui::BoxShadow::new(px(0.), px(0.), tint(0x22c55e, glow * 0.55)).blur_radius(px(18.));
        window.paint_drop_shadows(bounds, corners, &[shadow]);
    }
    let border = px(1. + glow);
    window.paint_quad(quad(
        bounds.dilate(border),
        px(3.),
        rgb(CRT_BG),
        border,
        Hsla::from(rgb(0x30363d)).blend(tint(0x22c55e, glow)),
        BorderStyle::Solid,
    ));
    let _ = window.paint_image(bounds, bounds, corners, image, 0, false);
    if opacity < 1. {
        window.paint_quad(gpui::fill(
            bounds.dilate(border),
            tint(CRT_PANEL, 1. - opacity),
        ));
    }
}

// Live rows reserve the final picture size once. During the effect the sibling
// canvas draws the pixels, so a frame never invalidates the cached Browser.
fn pasted_picture(
    line: usize,
    image: std::sync::Arc<gpui::RenderImage>,
    start: Instant,
    areas: std::rc::Rc<WatchAreas>,
    after: Option<Instant>,
    fixture: bool,
) -> gpui::Canvas<()> {
    let dimensions = image.size(0);
    let height = 176. * dimensions.height.0 as f32 / dimensions.width.0 as f32;
    canvas(
        |_, _, _| {},
        move |bounds, _, window, _| {
            let mask = window.content_mask().bounds;
            if fixture
                || (window.is_visible()
                    && start.elapsed() < PASTE_LIFE
                    && after.is_some()
                    && areas.clip(mask.intersect(&bounds)).is_some())
            {
                let mut pastes = areas.pastes.borrow_mut();
                if let Some(old) = pastes.iter_mut().find(|p| p.line == line) {
                    old.start = start;
                    old.image = std::sync::Arc::downgrade(&image);
                    old.placement = Some((bounds, mask));
                    return;
                }
                if fixture || after.is_some_and(|last| start >= last) {
                    pastes.push(Paste {
                        line,
                        start,
                        image: std::sync::Arc::downgrade(&image),
                        placement: Some((bounds, mask)),
                    });
                    return;
                }
            }
            paint_paste(window, bounds, image, PASTE_LIFE);
        },
    )
    .w(px(176.))
    .h(px(height))
    .mt(px(3.))
    .mb(px(7.))
    .flex_none()
}

/// The live picture and caption publish their actual positions during layout.
/// GPUI reuses these bounds with the browser's cached draw commands.
#[derive(Default)]
pub(crate) struct WatchAreas {
    pastes: RefCell<Vec<Paste>>,
    last_feed: Cell<Option<Instant>>,
    picture: Cell<Bounds<Pixels>>,
    page: Cell<(f32, f32)>,
    dots: Cell<Bounds<Pixels>>,
    pub(super) panel_top: Cell<Option<Pixels>>,
}

impl WatchAreas {
    pub(crate) fn for_window(window: &gpui::Window) -> std::rc::Rc<Self> {
        let areas = std::rc::Rc::new(Self::default());
        let weak = std::rc::Rc::downgrade(&areas);
        window
            .observe_window_visibility(move |_, _, _| {
                if let Some(areas) = weak.upgrade() {
                    areas.hide_feed();
                }
            })
            .detach();
        areas
    }

    fn hide_feed(&self) {
        self.last_feed.set(None);
    }

    // An image already in the log when the feed becomes visible is settled.
    fn begin_feed(&self, exposed: bool, now: Instant) -> Option<Instant> {
        let last = self.last_feed.replace(exposed.then_some(now));
        let mut pastes = self.pastes.borrow_mut();
        if !exposed || last.is_none() {
            pastes.clear();
            return None;
        }
        for p in pastes.iter_mut() {
            p.placement = None;
        }
        last
    }

    fn paint_pastes(
        &self,
        now: Instant,
        fixture: bool,
        window: &mut gpui::Window,
        exposed: impl FnOnce(&gpui::App) -> bool + 'static,
    ) {
        let mut running = false;
        self.pastes.borrow_mut().retain(|p| {
            let Some((bounds, mask)) = p.placement else {
                return false;
            };
            let Some(image) = p.image.upgrade() else {
                return false;
            };
            let Some(clip) = self.clip(mask) else {
                return false;
            };
            if !clip.intersects(&bounds) {
                return false;
            }
            let age = if fixture || self.last_feed.get().is_some() {
                now.saturating_duration_since(p.start)
            } else {
                PASTE_LIFE
            };
            window.with_content_mask(Some(gpui::ContentMask { bounds: clip }), |window| {
                paint_paste(window, bounds, image, age);
            });
            running |= age < PASTE_LIFE;
            // Keep the final pixels over the cached placeholder until the next
            // real feed render replaces it with a static picture.
            true
        });
        if running && !fixture && window.is_visible() {
            let root = window.current_view();
            window.on_next_frame(move |window, cx| {
                if window.is_visible() && exposed(cx) {
                    cx.notify(root);
                }
            });
        }
    }

    /// Only the paint mask shrinks. CSS coordinates still map to the whole picture.
    fn clip(&self, mut bounds: Bounds<Pixels>) -> Option<Bounds<Pixels>> {
        if let Some(top) = self.panel_top.get() {
            bounds.size.height = bounds.size.height.min(top - bounds.top());
        }
        (bounds.size.width > px(0.) && bounds.size.height > px(0.)).then_some(bounds)
    }

    fn can_animate(&self, cursor: bool) -> bool {
        (cursor && self.clip(self.picture.get()).is_some()) || self.clip(self.dots.get()).is_some()
    }
}

/// Notifying a nested GPUI view also invalidates its ancestors. Keep the watch
/// canvas beside the cached browser so only this small window root renders on a tick.
pub(crate) struct BrowserWindow(pub gpui::Entity<Browser>);

fn watch_stack<T: Render>(base: gpui::Entity<T>) -> gpui::Div {
    div()
        .size_full()
        .relative()
        .child(base.cached(gpui::StyleRefinement::default().size_full()))
}

impl Render for BrowserWindow {
    fn render(&mut self, _: &mut gpui::Window, cx: &mut Context<Self>) -> impl IntoElement {
        let browser = self.0.read(cx);
        if !browser.watch_exposed(cx) {
            browser.watch_areas.hide_feed();
            return self.0.clone().into_any_element();
        }
        let view = self.0.clone();
        let overlay = canvas(
            |_, _, _| {},
            move |_, _, window, cx| {
                let browser = view.read(cx);
                let Some(scan) = browser.scan.as_ref() else {
                    return;
                };
                let areas = &browser.watch_areas;
                let shot_time = scan.ui_shot_time;
                let now = shot_time.unwrap_or_else(Instant::now);
                if !areas.pastes.borrow().is_empty() {
                    let weak = view.downgrade();
                    areas.paint_pastes(now, shot_time.is_some(), window, move |cx| {
                        weak.upgrade()
                            .is_some_and(|view| view.read(cx).watch_exposed(cx))
                    });
                }
                let Some(agent) = shown_agent(&browser.scan_agents, browser.scan_view_agent) else {
                    return;
                };
                let tab = agent.tab;
                let area = areas.picture.get();
                let page = areas.page.get();
                let live = browser.watch_running(tab);
                let thinking = live.then(|| scan.thinking(tab)).flatten();
                let mark = watched_mark(&browser.scan_marks, tab).cloned();
                let age = mark
                    .as_ref()
                    .map(|mark| now.saturating_duration_since(mark.at));
                let dots = areas.dots.get();
                if let Some(label) = thinking
                    && window.is_visible()
                    && window.is_window_active()
                    && let Some(bounds) = areas.clip(dots)
                {
                    window.with_content_mask(Some(gpui::ContentMask { bounds }), |window| {
                        for i in 0..label.len().saturating_sub("thinking".len()) {
                            let dot = point(
                                dots.left() + px(3. + 7. * i as f32),
                                dots.center().y + px(3.),
                            );
                            window.paint_quad(gpui::fill(
                                Bounds::new(dot, size(px(2.), px(2.))),
                                rgb(CRT_FG),
                            ));
                        }
                    });
                }
                if let Some(mark) = mark
                    && let Some(bounds) = areas.clip(area)
                {
                    window.with_content_mask(Some(gpui::ContentMask { bounds }), |window| {
                        paint_mark(window, cx, &mark, area, page, now, live);
                    });
                } else if thinking.is_none() {
                    return;
                }
                if live && shot_time.is_none() {
                    let view = view.downgrade();
                    schedule_frame(age, tab, window, cx, move |cx| {
                        view.upgrade().is_some_and(|view| {
                            let browser = view.read(cx);
                            browser.watch_exposed(cx)
                                && browser.watch_running(tab)
                                && browser.watch_areas.can_animate(age.is_some())
                        })
                    });
                }
            },
        )
        .absolute()
        .inset_0();
        watch_stack(self.0.clone())
            .font_family(MONO)
            .child(overlay)
            .into_any_element()
    }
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
fn chip_look(status: TabStatus, agent: Option<u32>, lang: Lang) -> (String, u32, bool) {
    match (status, agent) {
        (TabStatus::Done, _) => ("✓".to_owned(), CRT_GREEN, false),
        (TabStatus::Failed, _) => ("✕".to_owned(), CRT_VULN, false),
        (TabStatus::Inspecting, Some(number)) => (format!("A{number}"), agent_color(number), false),
        (TabStatus::Skipped, _) => (lang.t("scan.view.skipped").to_owned(), CRT_DIM, false),
        (TabStatus::Inspecting | TabStatus::Opening, _) => (String::new(), CRT_DIM, true),
    }
}

/// A bar of the agent's page actions in a row that found no new endpoint, out of
/// the [`FRUITLESS_ACTIONS`] that end its worker, in `color`, with its action and
/// endpoint counts beside it. In a narrow card the counts wrap under the bar.
fn progress(
    agent: &ScanAgent,
    endpoints: u32,
    color: gpui::Rgba,
    width: f32,
    lang: Lang,
) -> gpui::Div {
    let done = (f32::from(agent.fruitless) / f32::from(FRUITLESS_ACTIONS)).min(1.0);
    let count = |n: u32, one, more| {
        let key = if n == 1 { one } else { more };
        lang.t(key).replace("{n}", &n.to_string())
    };
    let actions = u32::from(agent.actions);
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
        .child(div().text_color(rgb(CRT_DIM)).child(count(
            actions,
            "scan.view.action",
            "scan.view.actions",
        )))
        .child(div().text_color(rgb(CRT_DIM)).child(count(
            endpoints,
            "apimap.endpoint",
            "apimap.endpoints",
        )))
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
    // A sibling canvas paints last. Keep it behind dialogs by omitting it while
    // a window overlay is open, and use the normal browser view everywhere else.
    fn watch_exposed(&self, cx: &gpui::App) -> bool {
        self.tabs[self.active].kind == crate::app::TabKind::Scan
            && self.scan.is_some()
            && (self.redteam_running || !self.scan_marks.is_empty())
            && !self.spaces_open
            && !self.scan_log_full
            && (!self.chat_expanded || self.chat_collapsed)
            && self.palette.is_none()
            && self.decoder.is_none()
            && self.scope_editor.is_none()
            && self.match_replace.is_none()
            && self.comparer.is_none()
            && self.intruder.is_none()
            && self.sequencer.is_none()
            && self.collaborator.is_none()
            && !self.tools_menu_open
            && !self.panel_overflow_open
            && self.permissions.borrow().current_permission().is_none()
            && !self.onboarding.read(cx).is_visible()
            && !self.browser_import.read(cx).is_open()
    }

    fn watch_running(&self, tab: usize) -> bool {
        self.redteam_running
            && !self.spaces_open
            && (!self.chat_expanded || self.chat_collapsed)
            && !self.scan_log_full
            && self.tabs[self.active].kind == crate::app::TabKind::Scan
            && self.tabs[self.active].frame.is_some()
            && shown_agent(&self.scan_agents, self.scan_view_agent)
                .is_some_and(|agent| agent.tab == tab)
            && self
                .scan
                .as_ref()
                .is_some_and(|scan| scan.watch_running(tab))
    }

    pub(super) fn scan_page(&self, theme: &super::Theme, cx: &mut Context<Self>) -> AnyElement {
        let Some(scan) = self.scan.as_ref() else {
            return div()
                .id("scan-page")
                .flex_1()
                .size_full()
                .bg(rgb(CRT_BG))
                .into_any_element();
        };
        let (running, lang) = (self.redteam_running, self.lang);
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
            ("scan.view.endpoints", scan.site_endpoints() as u32)
        } else {
            ("scan.view.findings", scan.findings)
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
                .child(lang.t("common.stop"))
        } else {
            button
                .border_color(rgb(CRT_EDGE))
                .text_color(rgb(CRT_FG))
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.open_scan_tab(cx)))
                .child(lang.t("scan.view.results"))
        };
        // The start: the target tab is read for pages before any agent starts.
        let found = scan.pages_found().filter(|_| running);
        let pill = if found.is_some() {
            lang.t("scan.view.finding").to_owned()
        } else if running && working > 0 {
            lang.t("scan.view.working")
                .replace("{n}", &working.to_string())
        } else if running {
            lang.t("scan.view.starting").to_owned()
        } else if scan.unchecked_note(lang).is_some() {
            lang.t("scan.view.stopped").to_owned()
        } else {
            lang.t("scan.view.done").to_owned()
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
            .when(scan.fenced(), |row| row.child(self.fence_badge(theme)))
            .child(div().flex_1())
            .child(stat(
                lang.t("scan.view.pages"),
                match &found {
                    Some(found) => lang
                        .t("scan.view.found")
                        .replace("{n}", &found.len().to_string()),
                    // `12 of 57`
                    None if lang == Lang::Ko => scan.pages_progress().replace(" of ", "/"),
                    None => scan.pages_progress(),
                },
            ))
            .child(stat(lang.t(count_label), count.to_string()))
            .child(
                div()
                    .text_color(rgb(CRT_DIM))
                    .child(mmss(scan.elapsed_secs())),
            )
            .child(button);

        // The agent's page, fit to its shape inside the frame, with its colour around it.
        let color = rgb(agent.map_or(CRT_EDGE, |agent| agent_color(agent.number)));
        let frame = self.tabs[self.active].frame.clone();
        let page = self.scan_view_tab();
        let shape = page
            .and_then(|id| self.engine.size(id))
            .map_or((0, 0), |size| (size.width, size.height));
        let showing = frame.is_some() && shape.0 > 0 && shape.1 > 0 && !self.scan_log_full;
        let live = picture(frame, shape);
        let worker = agent.filter(|agent| showing && self.watch_running(agent.tab));
        let thinking = worker.and_then(|agent| scan.thinking(agent.tab)).is_some();
        let scale = self.engine.scale() * page.map_or(1.0, |id| self.engine.page_zoom(id));
        let areas = self.watch_areas.clone();
        areas.picture.set(Bounds::default());
        areas.dots.set(Bounds::default());
        let overlay = canvas(
            move |bounds, _, _| {
                if showing {
                    areas.picture.set(fit_inside(bounds, shape.0, shape.1));
                    areas
                        .page
                        .set((shape.0 as f32 / scale, shape.1 as f32 / scale));
                }
            },
            |_, _, _, _| {},
        )
        .size_full();
        let label = match agent {
            Some(agent) if found.is_some() => div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .text_color(color)
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(lang.t("scan.view.target")),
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
                        .child(lang.t("scan.view.links")),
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
                        .child(
                            lang.t("scan.view.agent")
                                .replace("{n}", &agent.number.to_string()),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .truncate()
                        .text_color(rgb(CRT_FG))
                        .child(path_of(&agent.page)),
                )
                .child(
                    div().text_color(rgb(CRT_DIM)).child(
                        lang.t("scan.view.watching")
                            .replace("{n}", &agent.number.to_string())
                            .replace("{total}", &agents.len().to_string()),
                    ),
                ),
            None => div()
                .text_color(rgb(CRT_DIM))
                .child(lang.t("scan.view.noAgent")),
        };
        let action = agent.filter(|_| found.is_none()).map(|agent| {
            let bar = agent
                .endpoints
                .map(|endpoints| progress(agent, endpoints, color, 120.0, lang));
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
                        .map(|label| {
                            if thinking {
                                let areas = self.watch_areas.clone();
                                label
                                    .flex()
                                    .items_center()
                                    .child(lang.t("scan.view.thinking"))
                                    .child(
                                        canvas(
                                            move |bounds, _, _| areas.dots.set(bounds),
                                            |_, _, _, _| {},
                                        )
                                        .w(px(24.))
                                        .h(px(16.)),
                                    )
                            } else {
                                label.child(
                                    agent
                                        .action
                                        .clone()
                                        .unwrap_or_else(|| lang.t("scan.view.waiting").into()),
                                )
                            }
                        }),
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

        let log = self.activity_log(scan, *theme, cx);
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
                            lang,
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
        theme: super::Theme,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let (live, lang) = (!self.scan_log_full, self.lang);
        let lines = scan.activity.lines();
        let removed = scan.activity.total - lines.len();
        let filtered = self.scan_log_agent.map(|agent| {
            if !live {
                return shown_lines(lines, Some(agent));
            }
            lines
                .iter()
                .enumerate()
                .filter_map(|(i, line)| {
                    let number = line
                        .agent
                        .or_else(|| self.discoveries.cards.get(&(removed + i + 1))?.number);
                    (number == Some(agent)).then_some(i)
                })
                .collect::<Vec<_>>()
        });
        let count = filtered.as_ref().map_or(lines.len(), Vec::len);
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
                .child(
                    lang.t("scan.view.onlyAgent")
                        .replace("{n}", &agent.to_string()),
                )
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
            .child(lang.t(if self.scan_log_full {
                "scan.view.live"
            } else {
                "scan.view.fullLog"
            }))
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
                    .child(lang.t("scan.view.activity")),
            )
            .children(filter)
            .child(div().flex_1())
            .child(toggle);
        let after = self
            .watch_areas
            .begin_feed(live && self.watch_exposed(cx), Instant::now());
        let rows = if live {
            let state = &self.scan_feed;
            let mut resized = self.discoveries.resized.borrow_mut();
            let (last, filter) = self.feed_start.replace((removed, self.scan_log_agent));
            if filter != self.scan_log_agent
                || removed < last
                || (removed != last && filter.is_some())
            {
                // Reset discards all measurements, including rows that lost pictures.
                resized.clear();
                state.reset(count);
                state.set_follow_mode(gpui::FollowMode::Tail);
            } else {
                if removed > last {
                    state.splice(0..(removed - last).min(state.item_count()), 0);
                }
                let old = state.item_count();
                if count > old {
                    state.splice(old..old, count - old);
                }
                for line in resized.drain(..) {
                    if let Some(index) = line.checked_sub(removed + 1)
                        && let Some(row) = filtered
                            .as_ref()
                            .map_or(Some(index), |rows| rows.binary_search(&index).ok())
                        && row < count
                    {
                        state.remeasure_items(row..row + 1);
                    }
                }
            }
            gpui::list(
                state.clone(),
                cx.processor(move |this, row: usize, _, cx| {
                    let index = filtered.as_ref().map_or(row, |indices| indices[row]);
                    let Some(scan) = this.scan.as_ref() else {
                        return div().into_any_element();
                    };
                    let Some(line) = scan.activity.lines().get(index) else {
                        return div().into_any_element();
                    };
                    let absolute = removed + index + 1;
                    let api = this.discoveries.cards.get(&absolute);
                    let picture = api.and_then(|card| {
                        let shot = this.discoveries.picture(card)?;
                        Some(pasted_picture(
                            absolute,
                            shot.image.clone(),
                            card.created,
                            this.watch_areas.clone(),
                            after,
                            scan.ui_shot_time.is_some(),
                        ))
                    });
                    let api = api.map(|card| (card, lang));
                    activity_row(index, line, api, picture, theme, cx.weak_entity())
                }),
            )
            .flex_1()
            .min_h_0()
            .w_full()
            .into_any_element()
        } else {
            uniform_list(
                "scan-activity",
                count,
                cx.processor(move |this, range: Range<usize>, _, cx| {
                    let Some(scan) = this.scan.as_ref() else {
                        return Vec::new();
                    };
                    let lines = scan.activity.lines();
                    range
                        .filter_map(|row| {
                            let index = filtered.as_ref().map_or(row, |indices| indices[row]);
                            let (line, browser) = (lines.get(index)?, cx.weak_entity());
                            Some(activity_row(index, line, None, None, theme, browser))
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
            }))
            .into_any_element()
        };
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
                        .child(lang.t("scan.view.noActivity")),
                )
            })
            .child(rows)
    }
}

/// The status of the call, `…` until it has one.
fn call_status(api: &crate::app::discoveries::Card, lang: Lang) -> String {
    let held = lang.t("status.held");
    api.status
        .map_or_else(|| "…".to_owned(), |code| status_text(code, held))
}

fn discovery_text(api: &crate::app::discoveries::Card, lang: Lang) -> gpui::Div {
    let status = match api.status {
        Some(200..=299) => rgb(0x22c55e),
        Some(300..=499) => rgb(0xf59e0b),
        Some(HELD) | None => rgb(CRT_DIM),
        Some(_) => rgb(0xef4444),
    };
    div()
        .flex()
        .items_center()
        .w_full()
        .min_w_0()
        .h(px(17.))
        .overflow_hidden()
        .child(
            div()
                .min_w_0()
                .truncate()
                .text_color(rgb(CRT_FG))
                .child(api.endpoint.clone()),
        )
        .child(
            div()
                .min_w_0()
                .truncate()
                .text_color(rgb(0x8b949e))
                .child(api.query.clone()),
        )
        .child(
            div()
                .flex_none()
                .ml(px(10.))
                .px(px(5.))
                .rounded(px(3.))
                .text_size(px(10.))
                .line_height(px(13.))
                .border_1()
                .border_color(status)
                .text_color(status)
                .child(call_status(api, lang)),
        )
        .children(api.shape.clone().map(|shape| {
            div()
                .ml(px(10.))
                .min_w_0()
                .truncate()
                .text_color(rgb(0x8b949e))
                .child(shape)
        }))
}

/// One line of the activity log, on one row: time, tag, agent and text. The text
/// is the scan's own, already scrubbed, shown as plain text. One that is too long for
/// the row ends in an ellipsis and is whole in the tooltip. A click on the agent
/// shows that agent's lines alone.
fn activity_row(
    index: usize,
    line: &Activity,
    api: Option<(&crate::app::discoveries::Card, Lang)>,
    picture: Option<gpui::Canvas<()>>,
    theme: super::Theme,
    browser: gpui::WeakEntity<Browser>,
) -> AnyElement {
    let agent = api.map_or(line.agent, |(card, _)| card.number);
    let whole = api.map_or_else(
        || line.text.clone(),
        |(api, lang)| {
            let shape = api.shape.as_deref().unwrap_or_default();
            let status = call_status(api, lang);
            format!("{}{} {status} {shape}", api.endpoint, api.query)
        },
    );
    let text = div()
        .id(("scan-log-text", index))
        .debug_selector(|| "scan-log-text".to_owned())
        .tooltip(super::text_tip(whole, theme));
    div()
        // A list gives its row no width: a long text would make it wider than the list.
        .w_full()
        .flex()
        .when_else(
            picture.is_some(),
            |row| row.items_start(),
            |row| row.items_center().h(px(17.)),
        )
        .gap(px(6.0))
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
        .when(api.is_some() && agent.is_none(), |row| {
            row.child(div().flex_none().w(px(24.)))
        })
        .when_some(agent, |row, agent| {
            row.child(
                div()
                    .id(("scan-log-agent", index))
                    .flex_none()
                    .w(px(24.0))
                    .text_color(rgb(agent_color(agent)))
                    .font_weight(FontWeight::SEMIBOLD)
                    .cursor_pointer()
                    .child(format!("A{agent}"))
                    .on_click(move |_, _, cx| {
                        let _ = browser.update(cx, |this, cx| {
                            this.scan_log_agent = Some(agent);
                            cx.notify();
                        });
                    }),
            )
        })
        .child(if let Some((api, lang)) = api {
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .child(text.w_full().child(discovery_text(api, lang)))
                .children(picture)
                .into_any_element()
        } else {
            text.flex_1()
                .min_w_0()
                .truncate()
                .text_color(rgb(CRT_FG))
                .child(line.text.clone())
                .into_any_element()
        })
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
fn start_rail(found: &[String], starts: usize, lang: Lang) -> gpui::Stateful<gpui::Div> {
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
            .child(
                div()
                    .text_color(rgb(CRT_DIM))
                    .child(lang.t("scan.view.waitsForPages")),
            )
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
                div()
                    .text_color(rgb(CRT_GREEN))
                    .child(lang.t("scan.view.starts"))
            } else {
                div()
                    .text_color(rgb(CRT_DIM))
                    .child(lang.t("scan.view.waits"))
            })
    });
    rail()
        .child(heading(lang.t("scan.view.agents")))
        .children(empty)
        .child(heading(lang.t("scan.view.pagesFound")))
        .children(rows)
        .child(
            div()
                .text_size(px(11.0))
                .text_color(rgb(CRT_DIM))
                .child(lang.t("scan.view.queue")),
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
        let (hover, lang) = (rgb(CRT_HOVER), self.lang);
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
                                    None if agent.working => {
                                        format!("❯ {}", lang.t("scan.view.starting"))
                                    }
                                    None => lang.t("scan.view.waiting").to_owned(),
                                }),
                        )
                        .children(
                            agent
                                .endpoints
                                .map(|endpoints| progress(agent, endpoints, color, 80.0, lang)),
                        ),
                )
        });
        let chips = scan.tabs.iter().map(|page| {
            let on = agents
                .iter()
                .find(|agent| agent.working && agent.page == page.url)
                .map(|agent| agent.number);
            let (mark, color, waiting) = chip_look(page.status, on, lang);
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
            .child(heading(lang.t("scan.view.agents")))
            .children(cards)
            .child(heading(lang.t("scan.view.pagesHeading")))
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

    fn action(tab: usize, kind: MarkKind, label: &str) -> ActionMark {
        ActionMark {
            tab,
            kind,
            point: rever_tools_browser::action_marks::RefPoint {
                scrolled: false,
                x: 100.0,
                y: 50.0,
                left: 80.0,
                top: 40.0,
                width: 40.0,
                height: 20.0,
            },
            label: label.to_owned(),
            at_ms: 0,
            measured_at: std::time::Instant::now(),
            scroll_delta_y: 0.,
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
    fn type_chips_never_keep_input_even_if_a_label_contains_it() {
        let mut marks = Vec::new();
        keep_marks(
            &mut marks,
            vec![
                action(1, MarkKind::Type, "blue plum"),
                action(2, MarkKind::Click, "button \"Save draft\""),
            ],
            Instant::now(),
        );
        assert_eq!(marks[0].caption, "Type ••••••••");
        assert!(!format!("{marks:?}").contains("blue plum"));
        assert_eq!(marks[1].caption, "Click button \"Save draft\"");
    }

    #[test]
    fn a_css_box_in_a_wide_picture_keeps_the_vertical_letterbox_offset() {
        let picture = fit_inside(area(10.0, 20.0, 400.0, 400.0), 1600, 800);
        assert_eq!(
            page_box(picture, (800.0, 400.0), (100.0, 50.0, 80.0, 32.0)),
            area(60.0, 145.0, 40.0, 16.0)
        );
    }

    fn click(tab: usize, x: f64) -> ActionMark {
        let mut mark = action(tab, MarkKind::Click, "button");
        mark.point.x = x;
        mark
    }

    #[test]
    fn a_new_target_starts_at_the_eased_position_even_mid_glide() {
        let now = Instant::now();
        let mut marks = Vec::new();
        keep_marks(&mut marks, vec![click(1, 20.0)], now);
        let start = now + Duration::from_secs(9);
        keep_marks(&mut marks, vec![click(1, 100.0)], start);
        let mid = start + Duration::from_millis(240);
        assert_eq!(marks[0].position(start), (20.0, 50.0));
        assert_eq!(marks[0].position(mid), (90.0, 50.0));
        assert_eq!(
            marks[0].position(start + Duration::from_millis(480)),
            (100.0, 50.0)
        );
        keep_marks(&mut marks, vec![click(1, 60.0)], mid);
        assert_eq!(marks[0].position(mid), (90.0, 50.0));
        assert_eq!(marks[0].position(mid + GLIDE), (60.0, 50.0));
    }

    #[test]
    fn navigating_in_the_click_batch_or_halfway_preserves_travel_and_arrival() {
        for delay in [Duration::ZERO, GLIDE / 2] {
            let mut marks = Vec::new();
            let start = Instant::now();
            keep_marks(&mut marks, vec![click(1, 20.)], start - MARK_LIFE);
            let page = action(1, MarkKind::Page, "");
            if delay.is_zero() {
                keep_marks(&mut marks, vec![click(1, 100.), page], start);
            } else {
                keep_marks(&mut marks, vec![click(1, 100.)], start);
                keep_marks(&mut marks, vec![page], start + delay);
            }
            let mark = &marks[0];
            assert_eq!(mark.at, start);
            assert_eq!(mark.position(start + GLIDE / 2), (90., 50.));
            assert_eq!(mark.position(start + GLIDE), (100., 50.));
            assert_eq!(mark.press_and_ripple(start + GLIDE), Some((1., 0.)));
            assert!(mark.caption.is_empty());
            assert_eq!(mark.rect, (0., 0., 0., 0.));
            keep_marks(
                &mut marks,
                vec![action(1, MarkKind::ScrollDown, "")],
                start + delay,
            );
            assert_eq!(marks[0].position(start + GLIDE), (100., 50.));
        }
    }

    #[test]
    fn the_press_and_ripple_start_on_arrival_and_finish_before_breathing() {
        assert_eq!(arrival(GLIDE - Duration::from_millis(1)), None);
        assert_eq!(arrival(GLIDE), Some((1.0, 0.0)));
        let (press, ripple) = arrival(GLIDE + Duration::from_millis(125)).unwrap();
        assert!((press - 0.8).abs() < 0.001);
        assert!((0.0..1.0).contains(&ripple));
        assert_eq!(arrival(GLIDE + Duration::from_millis(650)), None);
        assert_eq!(breath(GLIDE), 0.0);
        assert_eq!(breath(MARK_LIFE), 0.0);
        assert!((breath(MARK_LIFE + Duration::from_millis(600)) - 1.0).abs() < 0.001);
    }

    #[test]
    fn the_target_stays_centred_at_narrow_tablet_and_desktop_widths() {
        for width in [390., 820., 1440.] {
            let bounds = area(10., 16., width, 480.);
            let picture = fit_inside(bounds, 1600, 800);
            let target = page_box(picture, (800., 400.), (360., 190., 80., 20.));
            assert_eq!(target.center(), bounds.center());
        }
    }

    #[test]
    fn the_chip_and_trail_expire_but_the_brackets_and_arrow_stay() {
        let start = Instant::now();
        let mut marks = Vec::new();
        keep_marks(&mut marks, vec![click(1, 100.0)], start);
        assert_eq!(chip_alpha(Duration::from_secs(1)), 1.0);
        assert!(chip_alpha(Duration::from_millis(1500)) < 1.0);
        let end = Duration::from_millis(1600);
        assert_eq!(chip_alpha(end), 0.0);
        assert_eq!(bracket_alpha(end), 0.35);
        assert_eq!(trail_alpha(end), 0.0);
        keep_marks(&mut marks, vec![], start + end);
        assert_eq!(marks[0].position(start + end), (100.0, 50.0));
    }

    #[test]
    fn switching_agents_preserves_each_cursor_and_scroll_holds_its_position() {
        let start = Instant::now();
        let mut marks = Vec::new();
        assert!(watched_mark(&marks, 1).is_none());
        keep_marks(&mut marks, vec![click(1, 20.0), click(2, 80.0)], start);
        let now = start + MARK_LIFE;
        keep_marks(&mut marks, vec![action(1, MarkKind::ScrollDown, "")], now);
        assert_eq!(marks.len(), 2);
        assert_eq!(watched_mark(&marks, 2).unwrap().position(now), (80.0, 50.0));
        let first = watched_mark(&marks, 1).unwrap();
        assert_eq!(first.position(now), (20.0, 50.0));
        assert_eq!(first.caption, "scroll down");
    }

    #[test]
    fn a_first_scroll_anchors_the_next_glide_at_the_viewport_centre() {
        let start = Instant::now();
        let mut marks = Vec::new();
        let mut scroll = action(1, MarkKind::ScrollUp, "");
        scroll.point.x = 200.0;
        keep_marks(&mut marks, vec![scroll], start);
        assert_eq!(marks[0].position(start), (200.0, 50.0));
        keep_marks(&mut marks, vec![click(1, 10.0)], start + MARK_LIFE);
        assert_eq!(marks[0].position(start + MARK_LIFE), (200.0, 50.0));
    }

    #[test]
    fn automatic_scroll_cannot_interrupt_a_click_or_type_and_navigation_drops_the_target() {
        for kind in [MarkKind::Click, MarkKind::Type] {
            let start = Instant::now();
            let mut marks = Vec::new();
            keep_marks(&mut marks, vec![click(1, 20.)], start);
            let at = start + MARK_LIFE;
            let scroll = action(1, MarkKind::ScrollUp, "");
            keep_marks(
                &mut marks,
                vec![action(1, kind, "field"), scroll.clone()],
                at,
            );
            keep_marks(&mut marks, vec![scroll], at + GLIDE / 2);
            assert_eq!(marks[0].kind, kind);
            assert_eq!(marks[0].position(at + GLIDE), (100., 50.));
            keep_marks(
                &mut marks,
                vec![action(1, MarkKind::Page, "")],
                at + MARK_LIFE,
            );
            assert_eq!(marks[0].kind, MarkKind::Page);
            assert_eq!(marks[0].position(at + MARK_LIFE), (100., 50.));
            assert!(marks[0].caption.is_empty());
        }
    }

    #[test]
    fn hidden_or_stopped_views_never_schedule_a_frame() {
        for age in [Some(Duration::ZERO), Some(MARK_LIFE), None] {
            assert_eq!(frame_delay(false, true, true, age), None);
            assert_eq!(frame_delay(true, false, true, age), None);
        }
        assert_eq!(
            frame_delay(true, true, false, Some(Duration::ZERO)),
            Some(Duration::ZERO)
        );
        assert_eq!(frame_delay(true, true, false, Some(MARK_LIFE)), None);
        assert_eq!(
            frame_delay(true, true, true, None),
            Some(Duration::from_millis(275))
        );
        assert_eq!(
            frame_delay(true, true, true, Some(MARK_LIFE)),
            Some(Duration::from_millis(60))
        );
    }

    #[test]
    fn a_floating_panel_clips_the_picture_and_dots_without_rescaling_the_page() {
        let areas = WatchAreas::default();
        let picture = area(10., 100., 400., 200.);
        let dots = area(40., 310., 24., 16.);
        areas.picture.set(picture);
        areas.dots.set(dots);
        areas.panel_top.set(Some(px(318.)));
        assert_eq!(areas.clip(dots), Some(area(40., 310., 24., 8.)));
        assert_eq!(areas.clip(picture), Some(picture));
        areas.panel_top.set(Some(px(200.)));
        assert_eq!(areas.clip(picture), Some(area(10., 100., 400., 100.)));
        assert_eq!(areas.clip(dots), None);
        assert_eq!(areas.picture.get(), picture);
        assert!(areas.can_animate(true));
        assert!(!areas.can_animate(false));
        areas.panel_top.set(Some(px(100.)));
        assert_eq!(areas.clip(picture), None);
        assert!(!areas.can_animate(true));
        areas.panel_top.set(None);
        assert_eq!(areas.clip(picture), Some(picture));
        assert!(areas.can_animate(false));
    }

    #[test]
    fn paste_settles_before_its_glow_and_hidden_arrivals_are_static() {
        let bounds = area(30., 60., 176., 110.);
        let (start, opacity, glow) = paste_frame(bounds, Duration::ZERO);
        assert!(start.size.width > bounds.size.width);
        for ms in 0..=220 {
            let (frame, _, glow) = paste_frame(bounds, Duration::from_millis(ms));
            let edge = frame.dilate(px(1. + glow));
            assert!(edge.top() > bounds.top() - px(3.));
            assert!(edge.bottom() < bounds.bottom() + px(7.));
        }
        assert_eq!((opacity, glow), (0., 1.));
        let (settled, opacity, glow) = paste_frame(bounds, Duration::from_millis(220));
        assert_eq!((settled, opacity), (bounds, 1.));
        assert!(glow > 0. && glow < 1.);
        assert_eq!(paste_frame(bounds, PASTE_LIFE), (bounds, 1., 0.));
        let areas = WatchAreas::default();
        let now = Instant::now();
        assert!(
            !areas
                .begin_feed(true, now)
                .is_some_and(|after| after <= now)
        );
        assert_eq!(areas.begin_feed(true, now), Some(now));
        areas.hide_feed();
        assert_eq!(areas.begin_feed(true, now), None);
    }

    #[gpui::test]
    fn a_long_line_of_the_log_ends_inside_its_row(cx: &mut gpui::TestAppContext) {
        struct Log;
        impl Render for Log {
            fn render(&mut self, _: &mut gpui::Window, _: &mut Context<Self>) -> impl IntoElement {
                let line = Activity {
                    at: 0,
                    tag: ActivityTag::Phase,
                    agent: None,
                    text: "a line that goes on ".repeat(20),
                };
                let rows = uniform_list("log", 1, move |_, _, _| {
                    let (theme, browser) = (
                        super::super::Theme::light(),
                        gpui::WeakEntity::new_invalid(),
                    );
                    vec![activity_row(0, &line, None, None, theme, browser)]
                });
                div()
                    .w(px(400.0))
                    .h(px(40.0))
                    .flex()
                    .child(rows.size_full())
            }
        }
        let (_, cx) = cx.add_window_view(|_, _| Log);
        cx.run_until_parked();
        let text = cx.debug_bounds("scan-log-text").unwrap();
        assert_eq!(f32::from(text.right()), 388.0);
    }

    #[gpui::test]
    fn paste_frames_reuse_the_browser_and_stop_after_the_glow(cx: &mut gpui::TestAppContext) {
        use std::{rc::Rc, sync::Arc};
        struct Base {
            renders: Rc<Cell<usize>>,
            areas: Rc<WatchAreas>,
            start: Instant,
            image: Arc<gpui::RenderImage>,
        }
        impl Render for Base {
            fn render(&mut self, _: &mut gpui::Window, _: &mut Context<Self>) -> impl IntoElement {
                self.renders.set(self.renders.get() + 1);
                let after = self.areas.begin_feed(true, self.start);
                div().flex().flex_col().children((1..=2).map(|line| {
                    pasted_picture(
                        line,
                        self.image.clone(),
                        self.start,
                        self.areas.clone(),
                        after,
                        false,
                    )
                }))
            }
        }
        struct Watch {
            base: gpui::Entity<Base>,
            areas: Rc<WatchAreas>,
            now: Rc<Cell<Instant>>,
        }
        impl Render for Watch {
            fn render(&mut self, _: &mut gpui::Window, _: &mut Context<Self>) -> impl IntoElement {
                let areas = self.areas.clone();
                let now = self.now.get();
                watch_stack(self.base.clone()).child(
                    canvas(
                        |_, _, _| {},
                        move |_, _, window, _| {
                            areas.paint_pastes(now, false, window, |_| true);
                        },
                    )
                    .absolute()
                    .inset_0(),
                )
            }
        }
        let start = Instant::now();
        let areas = Rc::new(WatchAreas::default());
        areas.begin_feed(true, start);
        let renders = Rc::new(Cell::new(0));
        let now = Rc::new(Cell::new(start));
        let (_, cx) = cx.add_window_view(|_, cx| Watch {
            base: cx.new(|_| Base {
                renders: renders.clone(),
                areas: areas.clone(),
                start,
                image: Arc::new(gpui::RenderImage::new(vec![image::Frame::new(
                    image::RgbaImage::new(224, 140),
                )])),
            }),
            areas: areas.clone(),
            now: now.clone(),
        });
        cx.run_until_parked();
        let before = renders.get();
        assert!(before > 0);
        assert_eq!(areas.pastes.borrow().len(), 2);
        for ms in [70, 220, 600, 900] {
            now.set(start + Duration::from_millis(ms));
            assert!(cx.update(|window, cx| window.simulate_next_frame(cx)) > 0);
            cx.run_until_parked();
            assert_eq!(renders.get(), before);
        }
        assert_eq!(cx.update(|window, cx| window.simulate_next_frame(cx)), 0);
    }

    #[gpui::test]
    fn idle_wakes_recheck_activity_visibility_and_the_worker(cx: &mut gpui::TestAppContext) {
        use std::{cell::Cell, rc::Rc};
        struct Base(Rc<Cell<usize>>);
        impl Render for Base {
            fn render(&mut self, _: &mut gpui::Window, _: &mut Context<Self>) -> impl IntoElement {
                self.0.set(self.0.get() + 1);
                div().size_full()
            }
        }
        struct Watch {
            base: gpui::Entity<Base>,
            areas: Rc<WatchAreas>,
            cursor: bool,
            shown: bool,
            live: Rc<Cell<bool>>,
            paints: Rc<Cell<usize>>,
        }
        impl Render for Watch {
            fn render(&mut self, _: &mut gpui::Window, _: &mut Context<Self>) -> impl IntoElement {
                let live = self.live.clone();
                let paints = self.paints.clone();
                let age = self.cursor.then_some(MARK_LIFE);
                let areas = self.areas.clone();
                watch_stack(self.base.clone()).when(self.shown, |view| {
                    view.child(
                        canvas(
                            |_, _, _| {},
                            move |_, _, window, cx| {
                                paints.set(paints.get() + 1);
                                schedule_frame(age, 1, window, cx, move |_| {
                                    live.get() && areas.can_animate(age.is_some())
                                });
                            },
                        )
                        .absolute()
                        .inset_0(),
                    )
                })
            }
        }
        let live = Rc::new(Cell::new(true));
        let paints = Rc::new(Cell::new(0));
        let renders = Rc::new(Cell::new(0));
        let areas = Rc::new(WatchAreas::default());
        areas.picture.set(area(10., 100., 400., 200.));
        areas.dots.set(area(40., 310., 24., 16.));
        let (view, cx) = cx.add_window_view(|_, cx| Watch {
            areas: areas.clone(),
            base: cx.new(|_| Base(renders.clone())),
            cursor: true,
            shown: true,
            live: live.clone(),
            paints: paints.clone(),
        });
        let tick = |cx: &mut gpui::VisualTestContext| {
            cx.run_until_parked();
            let before = paints.get();
            cx.executor().advance_clock(Duration::from_millis(60));
            cx.run_until_parked();
            paints.get() - before
        };
        cx.update(|window, _| window.activate_window());
        assert_eq!(tick(cx), 1);
        let before = renders.get();
        assert!(before > 0);
        assert_eq!(tick(cx), 1);
        assert_eq!(tick(cx), 1);
        assert_eq!(renders.get(), before);
        view.update(cx, |view, cx| view.base.update(cx, |_, cx| cx.notify()));
        cx.run_until_parked();
        assert!(renders.get() > before);
        areas.panel_top.set(Some(px(200.)));
        assert_eq!(tick(cx), 1);
        // Cover the rest between scheduling and the timer firing.
        areas.panel_top.set(Some(px(100.)));
        assert_eq!(tick(cx), 0);
        view.update(cx, |_, cx| cx.notify());
        assert_eq!(tick(cx), 0);
        areas.panel_top.set(None);
        view.update(cx, |_, cx| cx.notify());
        assert_eq!(tick(cx), 1);
        live.set(false);
        assert_eq!(tick(cx), 0);
        live.set(true);
        view.update(cx, |_, cx| cx.notify());
        assert_eq!(tick(cx), 1);
        cx.deactivate_window();
        assert_eq!(tick(cx), 0);
        cx.update(|window, _| window.activate_window());
        view.update(cx, |_, cx| cx.notify());
        assert_eq!(tick(cx), 1);
        cx.simulate_visibility_change(gpui::WindowVisibility::Hidden);
        assert_eq!(tick(cx), 0);
        cx.simulate_visibility_change(gpui::WindowVisibility::Visible);
        view.update(cx, |view, cx| {
            view.shown = false;
            cx.notify();
        });
        assert_eq!(tick(cx), 0);
        view.update(cx, |view, cx| {
            view.shown = true;
            view.cursor = false;
            cx.notify();
        });
        cx.run_until_parked();
        let before = paints.get();
        cx.executor().advance_clock(Duration::from_millis(274));
        cx.run_until_parked();
        assert_eq!(paints.get(), before);
        cx.executor().advance_clock(Duration::from_millis(1));
        cx.run_until_parked();
        assert_eq!(paints.get(), before + 1);
    }

    #[test]
    fn only_the_last_mark_of_each_tab_counts_towards_the_cap() {
        let mut marks = Vec::new();
        let many = (0..MARK_CAP + 4).map(|tab| click(tab, 40.0)).collect();
        keep_marks(&mut marks, many, Instant::now());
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
                chip_look(TabStatus::Done, None, Lang::En),
                chip_look(TabStatus::Failed, None, Lang::En),
                chip_look(TabStatus::Inspecting, Some(3), Lang::En),
                chip_look(TabStatus::Skipped, None, Lang::Ko),
                chip_look(TabStatus::Opening, None, Lang::En),
            ],
            [
                ("✓".to_owned(), CRT_GREEN, false),
                ("✕".to_owned(), CRT_VULN, false),
                ("A3".to_owned(), 0xe0_a3_3e, false),
                ("건너뜀".to_owned(), CRT_DIM, false),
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
