//! UI-only evidence for the named API lines. Nothing here is written to the run log.
use std::collections::{BTreeMap, VecDeque};

use gpui::ImageId;
use rever_core::traffic::StoredRequest;
use rever_tools_browser::action_marks::{ActionMark, MarkKind, RefPoint};

use super::{
    App, Arc, Browser, Frame, Instant, PageFrame, RenderImage, RgbaImage, SharedString,
    TrafficStore,
};

const KEEP: usize = 30;
const WINDOW_MS: u64 = 3000;
pub(crate) const NEUTRAL: u32 = 0x8b949e;

pub(crate) fn method_color(method: &str) -> u32 {
    match method {
        "GET" => 0x22c55e,
        "POST" => 0xf59e0b,
        "DELETE" => 0xef4444,
        _ => NEUTRAL,
    }
}

pub(crate) struct Shot {
    tab: u64,
    at: u64,
    pub caption: SharedString,
    pub image: Option<Arc<RenderImage>>,
}

#[derive(Debug)]
pub(crate) struct Card {
    pub agent: Option<SharedString>,
    pub number: Option<u32>,
    pub method: SharedString,
    pub path: SharedString,
    pub query: SharedString,
    pub status: Option<u16>,
    pub status_text: SharedString,
    pub shape: Option<SharedString>,
    pub created: Instant,
    picture: Option<ImageId>,
    pending: Option<String>,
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
    fn response(&mut self, row: &StoredRequest) {
        if let Some(status) = row.status
            && self.status != Some(status)
        {
            self.status = Some(status);
            self.status_text = status.to_string().into();
        }
        if row.response_body.is_some()
            || row.response_body_error.is_some()
            || row.completed_at.is_some()
        {
            self.pending = None;
        }
        // Only small complete objects already in memory. Never materialize their values.
        if row.response_body_base64 == Some(true) || row.response_body_truncated == Some(true) {
            return;
        }
        if let Some(body) = row.response_body.as_deref().filter(|s| s.len() <= 8192)
            && let Ok(keys) = serde_json::from_str::<BTreeMap<String, serde::de::IgnoredAny>>(body)
        {
            let names = keys
                .keys()
                .filter(|k| field(k))
                .take(8)
                .map(String::as_str)
                .collect::<Vec<_>>();
            if !names.is_empty() {
                self.shape = Some(format!("{{ {} }}", names.join(" ")).into());
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct Discoveries {
    /// Indexed by the log's absolute line number, independent of its ring offset.
    pub cards: BTreeMap<usize, Card>,
    recent: VecDeque<usize>,
    shots: VecDeque<Shot>,
    // Keep typed fields covered in subsequent pictures of the same document.
    fields: BTreeMap<u64, Vec<RefPoint>>,
}

impl Discoveries {
    fn pair(&self, tab: Option<u64>, started: u64) -> Option<&Shot> {
        let tab = tab?;
        self.shots
            .iter()
            .filter(|s| {
                s.tab == tab
                    && started
                        .checked_sub(s.at)
                        .is_some_and(|age| age <= WINDOW_MS)
            })
            .max_by_key(|s| s.at)
            .filter(|s| s.image.is_some())
    }

    pub fn picture(&self, card: &Card) -> Option<&Shot> {
        let id = card.picture?;
        self.shots
            .iter()
            .find(|s| s.image.as_ref().is_some_and(|image| image.id == id))
    }

    pub(super) fn add(&mut self, line: usize, key: &str, row: &StoredRequest, number: Option<u32>) {
        let endpoint = crate::scan::clean_line(&crate::scan::activity_endpoint(key));
        let (method, path) = endpoint.split_once(' ').unwrap_or(("", &endpoint));
        let picture = self
            .pair(row.tab_id, row.started_at)
            .and_then(|s| s.image.as_ref())
            .map(|image| image.id);
        let mut card = Card {
            number,
            agent: number.map(|n| format!("agent {n}").into()),
            method: method.to_owned().into(),
            path: path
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
            created: Instant::now(),
            pending: Some(row.request_id.clone()),
        };
        card.response(row);
        self.cards.insert(line, card);
        self.recent.push_back(line);
        if self.recent.len() > KEEP
            && let Some(old) = self.recent.pop_front()
            && let Some(card) = self.cards.get_mut(&old)
        {
            card.picture = None;
            card.pending = None;
        }
    }

    pub(super) fn refresh(&mut self, store: &TrafficStore, removed: usize) {
        while self
            .cards
            .first_key_value()
            .is_some_and(|(&n, _)| n <= removed)
        {
            self.cards.pop_first();
        }
        for line in &self.recent {
            if let Some(card) = self.cards.get_mut(line)
                && let Some(id) = &card.pending
                && let Some(row) = store.get(id)
            {
                card.response(row);
            }
        }
    }

    pub(super) fn prune(&mut self, now: u64, mut release: impl FnMut(Arc<RenderImage>)) {
        self.shots.retain_mut(|s| {
            if now.saturating_sub(s.at) <= WINDOW_MS {
                return true;
            }
            if let Some(image) = s.image.take() {
                if self
                    .recent
                    .iter()
                    .any(|n| self.cards.get(n).and_then(|c| c.picture) == Some(image.id))
                {
                    s.image = Some(image);
                    return true;
                }
                release(image);
            }
            false
        });
    }

    pub(super) fn clear(&mut self, cx: &mut App) {
        for image in self.shots.drain(..).filter_map(|s| s.image) {
            cx.drop_image(image, None);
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
                self.discoveries.fields.remove(&tab);
                return;
            }
            MarkKind::ScrollUp | MarkKind::ScrollDown => {
                if let Some(fields) = self.discoveries.fields.get_mut(&tab) {
                    for field in fields {
                        field.top -= mark.scroll_delta_y;
                    }
                }
                return;
            }
            MarkKind::Click | MarkKind::Type => {}
        }
        let frame = if self.tabs[self.active].frame_source == Some(id) {
            self.tabs[self.active].frame.clone()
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
        if self.discoveries.shots.len() == KEEP {
            self.discoveries
                .prune(mark.at_ms, |image| cx.drop_image(image, None));
        }
        let shots = &mut self.discoveries.shots;
        if shots.len() == KEEP
            && let Some(image) = shots.pop_front().and_then(|s| s.image)
        {
            cx.drop_image(image, None);
        }
        let scale = self.engine.scale() * self.engine.page_zoom(id);
        let fields = self.discoveries.fields.entry(tab).or_default();
        let image = frame
            .filter(|_| fields.len() < KEEP)
            .and_then(|f| thumbnail(f, mark, scale, fields));
        if mark.kind == MarkKind::Type && fields.len() < KEEP && !fields.contains(&mark.point) {
            fields.push(mark.point);
        }
        // A missing picture also supersedes a previous action on this tab.
        shots.push_back(Shot {
            tab,
            at: mark.at_ms,
            caption: crate::scan::clean_line(&mark.action_caption).into(),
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
    let mut image = RgbaImage::new(W as u32, H as u32);
    for (i, pixel) in image.as_mut().as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let x = (i % W) as f32 + 0.5 - left;
        let y = (i / W) as f32 + 0.5 - top;
        let distance = (x - cx).powi(2) + (y - cy).powi(2);
        let edge = (x - x0).min(x1 - x).min(y - y0).min(y1 - y);
        if distance <= 49. || (-3.0..=0.0).contains(&edge) {
            pixel.copy_from_slice(&[94, 197, 34, 255]);
        } else if distance <= 81. || (mark.kind == MarkKind::Type && edge > 0.) {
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
            tab,
            at,
            caption: "Click Load more".into(),
            image: Some(Arc::new(RenderImage::new(vec![Frame::new(
                RgbaImage::new(1, 1),
            )]))),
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
        feed.shots.push_back(Shot {
            image: None,
            ..shot(2, 200)
        });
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
        let mut store = TrafficStore::default();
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
        feed.refresh(&store, 0);
        assert_eq!(feed.cards[&1].status, None);
        assert_eq!(feed.cards[&2].status, Some(201));
        assert_eq!(feed.cards[&2].shape.as_deref(), Some("{ id }"));
        feed.refresh(&store, 1);
        assert!(!feed.cards.contains_key(&1));
    }

    #[test]
    fn surface_rows_flip_and_the_typed_area_is_opaque() {
        let mark = ActionMark {
            tab: 1,
            kind: MarkKind::Type,
            at_ms: 1,
            scroll_delta_y: 0.,
            label: String::new(),
            action_caption: "Type in Search".into(),
            point: rever_tools_browser::action_marks::RefPoint {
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
        assert_eq!(small.get_pixel(112, 70).0, [94, 197, 34, 255]);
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
    fn unrecognised_method_uses_neutral_badge() {
        assert_eq!(method_color("PATCH"), NEUTRAL);
        assert_ne!(method_color("POST"), NEUTRAL);
    }
}
