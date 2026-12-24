//! UI-only evidence for the named API lines. Nothing here is written to the run log.
use std::collections::{BTreeMap, HashMap, VecDeque};

use gpui::ImageId;
use rever_core::traffic::StoredRequest;
use rever_tools_browser::action_marks::{ActionMark, MarkKind, RefPoint};

use super::{
    App, Arc, Browser, Engine, Frame, Instant, PageFrame, RenderImage, RgbaImage, SharedString,
    TabId,
};

const KEEP: usize = 30;
const WINDOW_MS: u64 = 3000;

pub(super) fn request_agent(
    tab: Option<u64>,
    agents: &[crate::scan::ScanAgent],
    webview: impl Fn(usize) -> Option<u64>,
) -> Option<u32> {
    let tab = tab?;
    agents
        .iter()
        .find_map(|agent| (webview(agent.tab)? == tab).then_some(agent.number))
}

// A rail frame can lag behind a paint by half a second. Only a successful
// capture of the most recent paint can supply coordinates for a new gesture.
type Viewport = (u32, u32, f32);

#[derive(Default)]
pub(super) enum EvidenceFrame {
    #[default]
    Unknown,
    Ready,
    Captured(Instant, Viewport),
}

impl EvidenceFrame {
    fn published(&mut self, now: Instant, viewport: Viewport) {
        if !matches!(self, Self::Unknown) {
            *self = Self::Captured(now, viewport);
        }
    }

    fn matches(&self, measurement: Instant, viewport: Viewport) -> bool {
        matches!(self, Self::Captured(at, view) if *at < measurement && *view == viewport)
    }
}

fn viewport(engine: &Engine, id: TabId) -> Option<Viewport> {
    let size = engine.size(id)?;
    Some((
        size.width,
        size.height,
        engine.scale() * engine.page_zoom(id),
    ))
}

pub(crate) struct Shot {
    tab: Option<u64>,
    at: u64,
    pub image: Arc<RenderImage>,
}

#[derive(Debug)]
pub(crate) struct Card {
    pub created: Instant,
    pub number: Option<u32>,
    pub endpoint: SharedString,
    pub query: SharedString,
    pub status: Option<u16>,
    pub status_text: SharedString,
    pub shape: Option<SharedString>,
    picture: Option<ImageId>,
}

fn field(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

fn query_names(url: &str) -> SharedString {
    let mut query = String::new();
    if let Ok(url) = url::Url::parse(url) {
        for (name, _) in url.query_pairs().filter(|(name, _)| field(name)).take(8) {
            query.push(if query.is_empty() { '?' } else { '&' });
            query.push_str(&name);
        }
    }
    query.into()
}

impl Card {
    fn response(&mut self, row: &StoredRequest) -> bool {
        if let Some(status) = row.status
            && self.status != Some(status)
        {
            self.status = Some(status);
            self.status_text = status.to_string().into();
        }
        if row.response_body.is_none() {
            return row.response_body_error.is_some() || row.completed_at.is_some();
        }
        // Only small complete objects already in memory. Never materialize their values.
        if row.response_body_base64 == Some(true) || row.response_body_truncated == Some(true) {
            return true;
        }
        if let Some(body) = row.response_body.as_deref().filter(|s| s.len() <= 8192)
            && let Ok(keys) = serde_json::from_str::<BTreeMap<String, serde::de::IgnoredAny>>(body)
        {
            let names = keys
                .keys()
                .filter(|k| field(k) && crate::scan_params::key_segment(k) != "{key}")
                .take(8)
                .map(String::as_str)
                .collect::<Vec<_>>();
            if !names.is_empty() {
                self.shape = Some(format!("{{ {} }}", names.join(" ")).into());
            }
        }
        true
    }
}

#[derive(Default)]
pub(crate) struct Discoveries {
    /// Indexed by the log's absolute line number, independent of its ring offset.
    pub cards: BTreeMap<usize, Card>,
    /// Absolute lines that lost a picture since the last live feed layout.
    pub resized: std::cell::RefCell<Vec<usize>>,
    recent: VecDeque<usize>,
    pending: HashMap<String, usize>,
    pub(super) frames: BTreeMap<u32, EvidenceFrame>,
    shots: VecDeque<Shot>,
    // Keep typed fields covered in subsequent pictures of the same document.
    fields: BTreeMap<u64, Vec<RefPoint>>,
}

impl Discoveries {
    pub(super) fn published(&mut self, engine: &Engine, id: TabId) {
        if let Some(frame) = self.frames.get_mut(&id.0)
            && let Some(view) = viewport(engine, id)
        {
            frame.published(Instant::now(), view);
        }
    }

    // Keep images already referenced by cards but never pair across a boundary.
    fn expire(&mut self, tab: u64) {
        for shot in &mut self.shots {
            if shot.tab == Some(tab) {
                shot.tab = None;
            }
        }
    }

    fn pair(&self, tab: Option<u64>, started: u64) -> Option<&Shot> {
        let tab = tab?;
        self.shots
            .iter()
            .filter(|s| {
                s.tab == Some(tab)
                    && started
                        .checked_sub(s.at)
                        .is_some_and(|age| age <= WINDOW_MS)
            })
            .max_by_key(|s| s.at)
    }

    pub fn picture(&self, card: &Card) -> Option<&Shot> {
        let id = card.picture?;
        self.shots.iter().find(|s| s.image.id == id)
    }

    pub(crate) fn add(&mut self, line: usize, key: &str, row: &StoredRequest, number: Option<u32>) {
        let endpoint = crate::scan::clean_line(&crate::scan::activity_endpoint(key));
        let picture = self.pair(row.tab_id, row.started_at).map(|s| s.image.id);
        let mut card = Card {
            created: Instant::now(),
            number,
            endpoint: endpoint
                .split(['?', '#'])
                .next()
                .unwrap_or_default()
                .to_owned()
                .into(),
            query: query_names(&row.url),
            status: None,
            status_text: "…".into(),
            shape: None,
            picture,
        };
        if !card.response(row) && !row.request_id.is_empty() {
            self.pending.insert(row.request_id.clone(), line);
        }
        self.cards.insert(line, card);
        self.recent.push_back(line);
        if self.recent.len() > KEEP
            && let Some(old) = self.recent.pop_front()
            && let Some(card) = self.cards.get_mut(&old)
            && card.picture.take().is_some()
        {
            self.resized.get_mut().push(old);
        }
    }

    pub(super) fn refresh(&mut self, rows: &[Arc<StoredRequest>], removed: usize) {
        let previous = self.cards.len();
        while self
            .cards
            .first_key_value()
            .is_some_and(|(&n, _)| n <= removed)
        {
            self.cards.pop_first();
        }
        if self.cards.len() != previous {
            self.resized.get_mut().retain(|n| *n > removed);
            self.pending.retain(|_, n| *n > removed);
        }
        if self.pending.is_empty() {
            return;
        }
        for row in rows {
            if let Some(line) = self.pending.get(&row.request_id)
                && let Some(card) = self.cards.get_mut(line)
                && card.response(row)
            {
                self.pending.remove(&row.request_id);
            }
        }
    }

    pub(super) fn prune(&mut self, now: u64, mut release: impl FnMut(Arc<RenderImage>)) {
        self.shots.retain(|s| {
            if (s.tab.is_some() && now.saturating_sub(s.at) <= WINDOW_MS)
                || self
                    .recent
                    .iter()
                    .any(|n| self.cards.get(n).and_then(|c| c.picture) == Some(s.image.id))
            {
                return true;
            }
            release(s.image.clone());
            false
        });
    }

    pub(super) fn clear(&mut self, mut release: impl FnMut(Arc<RenderImage>)) {
        for shot in self.shots.drain(..) {
            release(shot.image);
        }
        *self = Self::default();
    }
}

impl Browser {
    pub(super) fn remember_gesture(&mut self, mark: &ActionMark, cx: &mut App) {
        let Some(id) = self.scan_agent_tab(mark.tab) else {
            return;
        };
        let Some(tab) = self.engine.webview_u64(id) else {
            return;
        };
        match mark.kind {
            MarkKind::Page => {
                self.discoveries.expire(tab);
                self.discoveries.fields.remove(&tab);
                return;
            }
            MarkKind::ScrollUp | MarkKind::ScrollDown => {
                self.discoveries.expire(tab);
                self.discoveries.frames.remove(&id.0);
                if let Some(fields) = self.discoveries.fields.get_mut(&tab) {
                    for field in fields {
                        field.top -= mark.scroll_delta_y;
                    }
                }
                return;
            }
            MarkKind::Click | MarkKind::Type => {}
        }
        if mark.point.scrolled {
            self.discoveries.frames.remove(&id.0);
        }
        let view = viewport(&self.engine, id);
        let current = view.is_some_and(|size| {
            self.discoveries
                .frames
                .get(&id.0)
                .is_some_and(|frame| frame.matches(mark.measured_at, size))
        });
        let frame = if !current {
            None
        } else if self.shown_page() == id {
            self.tabs[self.active]
                .frame
                .clone()
                .filter(|_| self.tabs[self.active].frame_source == Some(id))
        } else {
            #[cfg(target_os = "macos")]
            {
                self.scan_thumbs
                    .iter()
                    .find(|(key, _)| *key == id)
                    .map(|(_, surface)| PageFrame::Surface(surface.clone()))
            }
            #[cfg(not(target_os = "macos"))]
            {
                None
            }
        };
        let fields = self.discoveries.fields.entry(tab).or_default();
        let image = frame
            .filter(|_| fields.len() < KEEP)
            .and_then(|f| thumbnail(f, mark, view?.2, fields));
        if mark.kind == MarkKind::Type && fields.len() < KEEP && !fields.contains(&mark.point) {
            fields.push(mark.point);
        }
        let Some(image) = image else {
            self.discoveries.expire(tab);
            return;
        };
        if self.discoveries.shots.len() == KEEP {
            self.discoveries
                .prune(mark.at_ms, |image| cx.drop_image(image, None));
        }
        let shots = &mut self.discoveries.shots;
        if shots.len() == KEEP
            && let Some(old) = shots.pop_front()
        {
            for line in &self.discoveries.recent {
                if let Some(card) = self.discoveries.cards.get_mut(line)
                    && card.picture == Some(old.image.id)
                {
                    card.picture = None;
                    self.discoveries.resized.get_mut().push(*line);
                }
            }
            cx.drop_image(old.image, None);
        }
        shots.push_back(Shot {
            tab: Some(tab),
            at: mark.at_ms,
            image,
        });
    }
}

const W: usize = 224;
const H: usize = 140;

// Read directly into the small image. GPUI's BGRA surface shader flips the GL rows.
fn thumbnail(
    frame: PageFrame,
    mark: &ActionMark,
    scale: f32,
    fields: &[RefPoint],
) -> Option<Arc<RenderImage>> {
    let small = match frame {
        PageFrame::Image(image) => {
            let size = image.size(0);
            let width = size.width.0 as usize;
            sample(
                image.as_bytes(0)?,
                (width, size.height.0 as usize),
                width * 4,
                false,
                mark,
                scale,
                fields,
            )?
        }
        #[cfg(target_os = "macos")]
        PageFrame::Surface(buffer) => {
            use objc2_core_video::*;
            let flags = CVPixelBufferLockFlags::ReadOnly;
            if CVPixelBufferGetPixelFormatType(&buffer) != kCVPixelFormatType_32BGRA ||
                // SAFETY: this retained, non-planar buffer stays alive through unlock.
                unsafe { CVPixelBufferLockBaseAddress(&buffer, flags) } != kCVReturnSuccess
            {
                return None;
            }
            let data = CVPixelBufferGetBaseAddress(&buffer);
            let result = if data.is_null() {
                None
            } else {
                // SAFETY: CoreVideo provides this many bytes for the duration of the read lock.
                let bytes = unsafe {
                    std::slice::from_raw_parts(data.cast::<u8>(), CVPixelBufferGetDataSize(&buffer))
                };
                sample(
                    bytes,
                    (
                        CVPixelBufferGetWidth(&buffer),
                        CVPixelBufferGetHeight(&buffer),
                    ),
                    CVPixelBufferGetBytesPerRow(&buffer),
                    true,
                    mark,
                    scale,
                    fields,
                )
            };
            // SAFETY: matches the successful read lock above, with no borrowed bytes escaping.
            unsafe { CVPixelBufferUnlockBaseAddress(&buffer, flags) };
            result?
        }
    };
    Some(Arc::new(RenderImage::new(vec![Frame::new(small)])))
}

fn sample(
    bytes: &[u8],
    (width, height): (usize, usize),
    stride: usize,
    flipped: bool,
    mark: &ActionMark,
    scale: f32,
    fields: &[RefPoint],
) -> Option<RgbaImage> {
    if width == 0 || height == 0 || stride < width * 4 || bytes.len() < stride * height {
        return None;
    }
    let ratio = (W as f32 / width as f32).min(H as f32 / height as f32);
    let left = (W as f32 - width as f32 * ratio) / 2.;
    let top = (H as f32 - height as f32 * ratio) / 2.;
    let p = &mark.point;
    let unit = scale * ratio;
    let (cx, cy) = (p.x as f32 * unit, p.y as f32 * unit);
    if !(0.0..width as f32 * ratio).contains(&cx) || !(0.0..height as f32 * ratio).contains(&cy) {
        return None;
    }
    let (x0, y0) = (p.left as f32 * unit, p.top as f32 * unit);
    let (x1, y1) = (x0 + p.width as f32 * unit, y0 + p.height as f32 * unit);
    // A two-pixel ring outside the control leaves even a short button label visible.
    let radius = ((y1 - y0) / 2. + 2.).max(9.);
    let half_line = ((x1 - x0) / 2. + 2. - radius).max(0.);
    let ring = radius.powi(2)..(radius + 2.).powi(2);
    let mut image = RgbaImage::new(W as u32, H as u32);
    for (i, pixel) in image.as_mut().as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let x = (i % W) as f32 + 0.5 - left;
        let y = (i / W) as f32 + 0.5 - top;
        let distance = ((x - cx).abs() - half_line).max(0.).powi(2) + (y - cy).powi(2);
        let edge = (x - x0).min(x1 - x).min(y - y0).min(y1 - y);
        if ring.contains(&distance) {
            pixel.copy_from_slice(&[94, 197, 34, 255]);
        } else if mark.kind == MarkKind::Type && edge > 0. {
            pixel.copy_from_slice(&[24, 19, 13, 255]);
        } else if x >= 0. && y >= 0. {
            let (sx, sy) = ((x / ratio) as usize, (y / ratio) as usize);
            if sx < width && sy < height {
                let row = if flipped { height - 1 - sy } else { sy };
                let start = row * stride + sx * 4;
                pixel.copy_from_slice(&bytes[start..start + 4]);
            }
        }
    }
    for field in fields {
        let x = left + field.left as f32 * unit;
        let y = top + field.top as f32 * unit;
        for row in
            (y.floor() as u32)..((y + field.height as f32 * unit).ceil() as u32).min(H as u32)
        {
            for col in
                (x.floor() as u32)..((x + field.width as f32 * unit).ceil() as u32).min(W as u32)
            {
                let pixel = image.get_pixel_mut(col, row);
                if pixel.0 != [94, 197, 34, 255] {
                    pixel.0 = [24, 19, 13, 255];
                }
            }
        }
    }
    Some(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shot(tab: u64, at: u64) -> Shot {
        Shot {
            tab: Some(tab),
            at,
            image: Arc::new(RenderImage::new(vec![Frame::new(RgbaImage::new(1, 1))])),
        }
    }

    #[test]
    fn scan_setup_closing_results_or_its_space_releases_pictures_and_resets_the_feed() {
        use crate::app::{
            SpaceId, Tab, TabKind, new_scan_feed, scan_tab, stop_scan_with, take_tab,
        };
        for whole_space in [false, true] {
            let space = SpaceId(1);
            let mut tabs = vec![
                Tab::client(TabId(1), space),
                Tab::client(TabId(2), SpaceId(2)),
            ];
            let watch = scan_tab(&mut tabs, space, TabKind::Scan, || TabId(3));
            let mut discoveries = Discoveries::default();
            discoveries.shots.push_back(shot(2, 100));
            let picture = Arc::downgrade(&discoveries.shots[0].image);
            discoveries.add(
                1,
                "GET https://b.test/items",
                &StoredRequest {
                    tab_id: Some(2),
                    started_at: 105,
                    ..Default::default()
                },
                Some(1),
            );
            let feed = new_scan_feed();
            feed.reset(1);
            let start = std::cell::Cell::new((42, Some(1)));
            let results = scan_tab(&mut tabs, space, TabKind::for_scan(false), || panic!());
            assert_eq!(watch, results);
            let indices = if whole_space {
                rever_ui_state::spaces::tabs_of(
                    &tabs.iter().map(|t| t.space).collect::<Vec<_>>(),
                    space,
                )
            } else {
                vec![results]
            };
            let mut dropped = 0;
            for index in indices.into_iter().rev() {
                let tab = take_tab(
                    &mut tabs,
                    index,
                    &Default::default(),
                    &mut discoveries,
                    &feed,
                    &start,
                    |_| dropped += 1,
                );
                let (mut summary, mut source, mut analysts) = Default::default();
                let sessions = [&mut source, &mut analysts];
                assert!(!stop_scan_with(&tab, None, &mut summary, sessions));
            }
            assert_eq!(dropped, 1);
            assert!(picture.upgrade().is_none());
            assert!(discoveries.cards.is_empty());
            assert_eq!(feed.item_count(), 0);
            assert_eq!(start.get(), (0, None));
            assert_eq!(tabs.len(), if whole_space { 1 } else { 2 });
        }
    }

    #[test]
    fn last_action_on_the_request_tab_before_start_only() {
        let mut feed = Discoveries::default();
        feed.shots
            .extend([shot(2, 100), shot(1, 120), shot(2, 130), shot(2, 180)]);
        assert_eq!(feed.pair(Some(2), 150).unwrap().at, 130);
        assert_eq!(feed.pair(Some(1), 3120).unwrap().at, 120);
        assert!(feed.pair(Some(1), 3121).is_none());
        assert!(feed.pair(Some(2), 99).is_none());
        assert!(feed.pair(Some(3), 130).is_none());
        assert!(feed.pair(None, 130).is_none());
        feed.expire(2);
        assert!(feed.pair(Some(2), 201).is_none());
    }

    #[test]
    fn only_newest_thirty_cards_can_show_pictures_even_when_shared() {
        let mut feed = Discoveries::default();
        feed.shots.push_back(shot(2, 100));
        let row = StoredRequest {
            tab_id: Some(2),
            started_at: 105,
            ..Default::default()
        };
        for n in 1..=31 {
            feed.add(n, "GET https://b.test/items", &row, Some(1));
        }
        assert!(feed.cards[&1].picture.is_none());
        assert_eq!(feed.resized.take(), [1]);
        assert_eq!(feed.cards[&2].picture, feed.cards[&31].picture);
        assert!(feed.cards[&31].picture.is_some());
        assert_eq!(feed.shots.len(), 1);
        for n in 32..=61 {
            feed.add(
                n,
                "GET https://b.test/items",
                &StoredRequest::default(),
                None,
            );
        }
        assert!(feed.cards.values().all(|c| c.picture.is_none()));
    }

    #[test]
    fn values_and_nested_fields_are_absent() {
        let row = StoredRequest {
            url: "https://b.test/items?q=blue&limit=100".into(),
            request_post_data: Some("blue".into()),
            response_body: Some(r#"{"items":[{"id":"blue"}],"total":100}"#.into()),
            ..Default::default()
        };
        let mut feed = Discoveries::default();
        feed.add(1, "POST https://b.test/items", &row, None);
        let card = &feed.cards[&1];
        assert_eq!(card.query.as_str(), "?q&limit");
        assert_eq!(card.shape.as_deref(), Some("{ items total }"));
        assert!(!format!("{card:?}").contains("blue"));
    }

    #[test]
    fn a_late_response_updates_only_its_own_card() {
        let mut feed = Discoveries::default();
        let mut store = rever_core::traffic::TrafficStore::default();
        for (line, id) in [(1, "first"), (2, "second")] {
            let row = StoredRequest {
                request_id: id.into(),
                ..Default::default()
            };
            feed.add(line, "GET https://b.test/items", &row, None);
        }
        store.upsert(
            rever_core::traffic::RequestPatch {
                request_id: "second".into(),
                status: Some(201),
                response_body: Some(r#"{"id":"blue"}"#.into()),
                ..Default::default()
            },
            500,
        );
        for n in 3..=33 {
            feed.add(
                n,
                "GET https://b.test/items",
                &StoredRequest::default(),
                None,
            );
        }
        feed.refresh(&store.live_snapshot(), 0);
        assert_eq!(feed.cards[&1].status, None);
        assert_eq!(feed.cards[&2].status, Some(201));
        assert_eq!(feed.cards[&2].shape.as_deref(), Some("{ id }"));
        feed.refresh(&store.live_snapshot(), 1);
        assert!(!feed.cards.contains_key(&1));
        assert!(feed.pending.is_empty());
    }

    #[test]
    fn surface_rows_flip_and_the_typed_area_is_opaque() {
        let mark = ActionMark {
            tab: 1,
            kind: MarkKind::Type,
            at_ms: 1,
            measured_at: std::time::Instant::now(),
            scroll_delta_y: 0.,
            label: String::new(),
            point: rever_tools_browser::action_marks::RefPoint {
                scrolled: false,
                x: 56.,
                y: 35.,
                left: 30.,
                top: 28.,
                width: 52.,
                height: 14.,
            },
        };
        let mut bytes = vec![255; W * H * 4];
        bytes[(H - 1) * W * 4] = 12;
        let small = sample(&bytes, (W, H), W * 4, true, &mark, 2., &[]).unwrap();
        assert_eq!(small.get_pixel(0, 0).0[0], 12);
        assert_eq!(small.get_pixel(112, 70).0, [24, 19, 13, 255]);
        assert_eq!(small.get_pixel(121, 70).0, [24, 19, 13, 255]);
        assert_eq!(small.get_pixel(112, 86).0, [94, 197, 34, 255]);
        assert_eq!(small.get_pixel(75, 70).0, [24, 19, 13, 255]);
        assert_eq!(small.get_pixel(20, 70).0, [255; 4]);
        let next = ActionMark {
            kind: MarkKind::Click,
            point: RefPoint {
                x: 4.,
                y: 4.,
                ..Default::default()
            },
            ..mark.clone()
        };
        let after = sample(&bytes, (W, H), W * 4, true, &next, 2., &[mark.point]).unwrap();
        assert_eq!(after.get_pixel(75, 70).0, [24, 19, 13, 255]);
        assert_eq!(after.get_pixel(8, 8).0, [255; 4]);
    }

    #[test]
    fn expired_unpaired_shots_do_not_displace_card_pictures() {
        let mut feed = Discoveries::default();
        feed.shots
            .extend([shot(1, 100), shot(2, 130), shot(1, 3900)]);
        let row = StoredRequest {
            tab_id: Some(1),
            started_at: 110,
            ..Default::default()
        };
        feed.add(1, "GET https://b.test/items", &row, Some(1));
        feed.prune(4000, |_| {});
        assert_eq!(feed.shots.len(), 2);
        assert_eq!(feed.picture(&feed.cards[&1]).unwrap().at, 100);
        assert_eq!(feed.pair(Some(1), 4000).unwrap().at, 3900);
    }

    #[test]
    fn id_like_response_keys_are_not_labels() {
        let mut feed = Discoveries::default();
        let row = StoredRequest {
            response_body: Some(r#"{"123":1,"beee0000-abcd-abcd-abcd-123456789012":2,"accdead0accdead0":3,"total":4}"#.into()),
            ..Default::default()
        };
        feed.add(1, "GET https://b.test/items", &row, None);
        assert_eq!(feed.cards[&1].shape.as_deref(), Some("{ total }"));
    }

    #[test]
    fn navigation_and_missing_frames_expire_only_unpublished_matches() {
        let mut feed = Discoveries::default();
        feed.shots.extend((1..=30).map(|tab| shot(tab, 100)));
        let row = StoredRequest {
            tab_id: Some(1),
            started_at: 110,
            ..Default::default()
        };
        feed.add(1, "GET https://b.test/items", &row, Some(1));
        feed.expire(1);
        feed.add(2, "GET https://b.test/next", &row, Some(1));
        assert!(feed.picture(&feed.cards[&1]).is_some());
        assert!(feed.picture(&feed.cards[&2]).is_none());
        assert!(feed.pair(Some(2), 120).is_some());
        assert_eq!(feed.shots.len(), KEEP);
        let mut dropped = 0;
        feed.clear(|_| dropped += 1);
        assert_eq!(dropped, KEEP);
        assert!(feed.cards.is_empty() && feed.shots.is_empty());
    }

    #[test]
    fn require_a_current_frame_from_before_measurement() {
        let now = Instant::now();
        let later = now + std::time::Duration::from_millis(1);
        let mut frame = EvidenceFrame::default();
        let size = (800, 600, 2.);
        frame.published(now, size);
        assert!(!frame.matches(later, size));
        frame = EvidenceFrame::Ready;
        frame.published(now, size);
        assert!(frame.matches(later, size));
        assert!(!frame.matches(later, (800, 600, 1.)));
        assert!(!frame.matches(later, (400, 300, 2.)));
        frame = EvidenceFrame::Ready;
        assert!(!frame.matches(later, size));
        frame.published(later, size);
        assert!(!frame.matches(now, size));
    }

    #[test]
    fn a_paired_discovery_keeps_its_picture_and_agent() {
        let mut feed = Discoveries::default();
        feed.shots.push_back(shot(2, 100));
        let row = StoredRequest {
            tab_id: Some(2),
            started_at: 105,
            ..Default::default()
        };
        feed.add(1, "PATCH https://b.test/items", &row, Some(3));
        assert_eq!(feed.cards[&1].number, Some(3));
        assert!(feed.picture(&feed.cards[&1]).is_some());
        assert_eq!(feed.cards[&1].endpoint.as_str(), "PATCH /items");
    }

    fn unpaired_agent(method: &str, tab_id: u64) -> Option<u32> {
        let agents =
            crate::scan::ScanRun::ui_shot_agents("https://b.test/", &[(0, 0); 2], 5).agents();
        let row = StoredRequest {
            method: method.into(),
            tab_id: Some(tab_id),
            ..Default::default()
        };
        let number = request_agent(row.tab_id, &agents, |slot| match slot {
            5 => Some(41),
            6 => Some(73),
            _ => None,
        });
        let mut feed = Discoveries::default();
        feed.add(1, &format!("{method} https://b.test/items"), &row, number);
        assert!(feed.picture(&feed.cards[&1]).is_none());
        feed.cards[&1].number
    }

    #[test]
    fn unpaired_get_shows_the_agent_assigned_to_the_tab() {
        assert_eq!(unpaired_agent("GET", 73), Some(2));
    }

    #[test]
    fn unpaired_options_shows_the_agent_assigned_to_the_tab() {
        assert_eq!(unpaired_agent("OPTIONS", 73), Some(2));
    }

    #[test]
    fn unassigned_tab_has_no_agent() {
        assert_eq!(unpaired_agent("GET", 99), None);
    }
}
