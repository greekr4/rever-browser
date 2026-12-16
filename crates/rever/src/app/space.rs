use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui::{App, Context, RenderImage, Window};
use image::Frame;

use rever_ui_state::spaces as space_rules;

use crate::engine::TabId;

use super::Browser;

/// How long the grid view of the spaces takes to zoom open or shut.
pub(crate) const SPACES_ZOOM: Duration = Duration::from_millis(260);

/// A space: a group of tabs with a tab strip of its own. One space is shown at a
/// time; the grid view shows them all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SpaceId(pub u32);

/// The space that holds a scan's page tabs. It is in no space list, so no tab strip,
/// grid tile or tab shortcut shows them: the scan view tab does.
pub(crate) const SCAN_SPACE: SpaceId = SpaceId(u32::MAX);

pub(crate) struct Space {
    pub id: SpaceId,
    pub name: String,
    /// The tab the space showed when it was last left, shown again on return.
    pub shown: Option<TabId>,
}

impl Browser {
    /// Each tab's space, in tab order.
    pub(super) fn tab_spaces(&self) -> Vec<SpaceId> {
        self.tabs.iter().map(|tab| tab.space).collect()
    }

    /// The positions of the shown space's tabs: what the tab strip holds.
    pub fn space_tabs(&self) -> Vec<usize> {
        space_rules::tabs_of(&self.tab_spaces(), self.space)
    }

    /// Show `space`: the tab it showed last, else its first one.
    pub fn enter_space(&mut self, space: SpaceId, window: &mut Window, cx: &mut Context<Self>) {
        let shown = self
            .spaces
            .iter()
            .find(|entry| entry.id == space)
            .and_then(|entry| entry.shown);
        let index = self
            .tabs
            .iter()
            .position(|tab| Some(tab.id) == shown)
            .or_else(|| self.tabs.iter().position(|tab| tab.space == space));
        if let Some(index) = index {
            self.select_tab(index, window, cx);
        }
    }

    /// Start a space with one new tab and show it.
    pub fn new_space(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let taken: Vec<String> = self.spaces.iter().map(|space| space.name.clone()).collect();
        let id = SpaceId(self.next_space);
        self.next_space += 1;
        self.spaces.push(Space {
            id,
            name: space_rules::new_space_name(&taken),
            shown: None,
        });
        // The new tab lands in the space that is shown.
        self.space = id;
        self.new_tab(window, cx);
    }

    /// Close a space with all its tabs. The last space stays, as the last tab does.
    pub fn close_space(&mut self, space: SpaceId, window: &mut Window, cx: &mut Context<Self>) {
        if self.spaces.len() <= 1 {
            return;
        }
        let shown = self.tabs.get(self.active).map(|tab| tab.id);
        for index in space_rules::tabs_of(&self.tab_spaces(), space)
            .into_iter()
            .rev()
        {
            self.drop_tab(index, window, cx);
        }
        self.spaces.retain(|entry| entry.id != space);
        if let Some(at) = self.space_shots.iter().position(|(of, _)| *of == space) {
            let _ = window.drop_image(self.space_shots.remove(at).1);
        }
        // The shown tab stays shown when it survived; else the first space takes over.
        match self.tabs.iter().position(|tab| Some(tab.id) == shown) {
            Some(index) => self.select_tab(index, window, cx),
            None => self.enter_space(self.spaces[0].id, window, cx),
        }
    }

    /// Open the grid view of the spaces, or go back from it to the space that is shown.
    pub fn toggle_spaces(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.spaces_open {
            return self.leave_spaces(self.space, window, cx);
        }
        self.spaces_open = true;
        window.focus(&self.spaces_focus, cx);
        self.capture_spaces(window);
        // The page shrinks into its tile.
        self.spaces_zoom = Some((Instant::now(), self.space, true));
        cx.notify();
    }

    /// Go from the grid view into `space`: its tile grows to fill the window, then the
    /// space itself is shown.
    pub fn leave_spaces(&mut self, space: SpaceId, window: &mut Window, cx: &mut Context<Self>) {
        // Already on the way out.
        if matches!(self.spaces_zoom, Some((_, _, false))) {
            return;
        }
        self.spaces_zoom = Some((Instant::now(), space, false));
        cx.spawn_in(window, async move |this, cx| {
            cx.background_executor().timer(SPACES_ZOOM).await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.close_spaces(window, cx);
                this.enter_space(space, window, cx);
            });
        })
        .detach();
        cx.notify();
    }

    /// Take the grid view away at once.
    pub fn close_spaces(&mut self, window: &mut Window, cx: &mut App) {
        self.spaces_open = false;
        self.spaces_zoom = None;
        // The pictures are a page's worth of pixels each: gone with the view.
        for (_, shot) in self.space_shots.drain(..) {
            let _ = window.drop_image(shot);
        }
        window.focus(&self.page_focus, cx);
    }

    /// Take a picture of each space's page for the grid view. A sleeping page has
    /// none: its tile shows the page's title instead.
    pub(super) fn capture_spaces(&mut self, window: &mut Window) {
        self.space_shots_at = Instant::now();
        for space in &self.spaces {
            let tab = self
                .tabs
                .iter()
                .find(|tab| Some(tab.id) == space.shown)
                .or_else(|| self.tabs.iter().find(|tab| tab.space == space.id));
            let Some(image) = tab
                .filter(|tab| !tab.asleep)
                .and_then(|tab| self.engine.frame_bgra(tab.id))
            else {
                continue;
            };
            let shot = Arc::new(RenderImage::new(vec![Frame::new(image)]));
            match self.space_shots.iter_mut().find(|(of, _)| *of == space.id) {
                Some((_, old)) => {
                    let _ = window.drop_image(std::mem::replace(old, shot));
                }
                None => self.space_shots.push((space.id, shot)),
            }
        }
    }
}
