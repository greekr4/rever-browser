//! The page as an accessibility outline whose
//! actionable lines carry short refs (`r1`, `r2`, …) the agent clicks and types by.
//!
//! The TypeScript read Chrome's accessibility tree, DOM snapshot and frame trees
//! over the DevTools protocol. This engine offers none of that: the only page
//! access is [`Browser::evaluate`]. So one script, `page_script.js`, walks the
//! DOM inside the page and reports the same facts in the same payload shapes
//! (role, name, value, states, boxes, click signals, same-origin frames), and the
//! outline is built from them here exactly as before. What was a backendNodeId
//! is a number the script gives each element for as long as it lives; the
//! elements behind the current refs are kept page-side, so a later action finds
//! them again by ref.
//!
//! Gestures are not here. Clicking, hovering, typing and dragging were this
//! file's wrappers around the human-shaped input path; a tool builds them from
//! [`Snapshotter::point_for_ref`] and its own input code, so no shortcut exists
//! that skips that path.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use rever_tools_api::caller::{AgentId, holder, in_saved_steps, keeps_refs};
use rever_tools_api::tool::{BoxFuture, Browser, Input};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::frames::{self, FramePayload, FrameTree, collect_frames};
use crate::layout::{
    CaptureResult, ClickScanPayload, MAX_SCANNED_ELEMENTS, MAX_SHADOW_DEPTH, NodeLayout,
    PageLayout, Viewport, capture_page_layout, scan_clickable,
};
use crate::meaning::{Laid, Meaning, Meant, Moved, Numbers, Part, Stood, meanings};
use crate::selector;

/// The page-side half: a function expression called as `(script)(command, argument)`.
const PAGE_SCRIPT: &str = include_str!("page_script.js");

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct AxValue {
    pub value: Option<Value>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct AxProperty {
    pub name: String,
    pub value: AxValue,
}

/// One accessibility node, in the shape Chrome's `Accessibility.getFullAXTree`
/// reported it and the page script now does.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AxNode {
    pub node_id: String,
    pub ignored: bool,
    pub child_ids: Vec<String>,
    pub role: Option<AxValue>,
    pub name: Option<AxValue>,
    pub value: Option<AxValue>,
    /// What a field held before an agent typed into it, while the text of the agent is in it,
    /// or the point in time that a `<time>` words in its own way.
    pub before: Option<AxValue>,
    /// That time is now, so it may be a clock.
    pub moves: bool,
    pub properties: Vec<AxProperty>,
    #[serde(rename = "backendDOMNodeId")]
    pub backend_dom_node_id: Option<u64>,
}

impl AxNode {
    /// The role name; empty when the node has none.
    pub fn role(&self) -> String {
        text_of(self.role.as_ref())
    }

    /// The accessible name, trimmed; empty when the node has none.
    pub fn name(&self) -> String {
        js_trim(&text_of(self.name.as_ref())).to_owned()
    }
}

pub(crate) fn text_of(value: Option<&AxValue>) -> String {
    value
        .and_then(|v| v.value.as_ref())
        .map(js_string)
        .unwrap_or_default()
}

/// JavaScript's `String(value)` for the values a payload carries.
fn js_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        // A whole number prints without a fraction, however it was encoded.
        Value::Number(n) => match n.as_f64() {
            Some(f) if n.is_f64() && f.fract() == 0.0 && f.abs() < 1e21 => format!("{f:.0}"),
            _ => n.to_string(),
        },
        other => other.to_string(),
    }
}

/// JavaScript truthiness.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// JavaScript's `String.prototype.trim`: its whitespace set has U+FEFF and lacks
/// U+0085, unlike Rust's.
fn js_trim(text: &str) -> &str {
    text.trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
}

#[derive(Clone, Debug, PartialEq)]
pub struct RefEntry {
    /// The page script's number for the element.
    pub backend_node_id: u64,
    pub role: String,
    pub name: String,
}

const SKIP_ROLES: [&str; 9] = [
    "none",
    "generic",
    "InlineTextBox",
    "LineBreak",
    "presentation",
    "LayoutTable",
    "LayoutTableRow",
    "LayoutTableCell",
    "LayoutTableColumn",
];

/// Roles whose subtree is label, not structure. A button or link already prints
/// its accessible name, so everything under it repeats information the agent
/// has - except a control nested inside, which keeps its own ref and survives.
pub(crate) const LABEL_ONLY_SUBTREE: [&str; 6] =
    ["button", "link", "menuitem", "tab", "option", "switch"];

pub(crate) const ACTIONABLE_ROLES: [&str; 17] = [
    "button",
    "link",
    "textbox",
    "searchbox",
    // A number, a date or a time field: without a ref a form that asks for one could
    // not be filled in.
    "spinbutton",
    "Date",
    "DateTime",
    "InputTime",
    "combobox",
    "checkbox",
    "radio",
    "menuitem",
    "tab",
    "switch",
    "slider",
    "option",
    // A `<select multiple>` renders as a listbox whose options carry refs while
    // the element itself carried none — leaving browser_select_option with
    // nothing to address, so a multi-select could not be answered at all.
    "listbox",
];

/// Depth-limited: labels come from a node's own text, not a whole subtree dump.
const TEXT_LABEL_DEPTH: usize = 3;

/// First piece of visible text under a node, used to name role-less click targets.
pub fn first_text(node: &AxNode, scope: &HashMap<String, AxNode>, depth: usize) -> String {
    if depth > TEXT_LABEL_DEPTH {
        return String::new();
    }
    for id in &node.child_ids {
        let Some(child) = scope.get(id) else { continue };
        let name = child.name();
        if child.role() == "StaticText" && !name.is_empty() {
            return name;
        }
        let nested = first_text(child, scope, depth + 1);
        if !nested.is_empty() {
            return nested;
        }
    }
    String::new()
}

/// Of a text, the UTF-16 units that the outline prints.
const MAX_UNITS: usize = 80;

/// `JSON.stringify` of the text cut to [`MAX_UNITS`], as the outline prints names.
fn quote(text: &str) -> String {
    let json = |text: &str| Value::from(text).to_string();
    if text.encode_utf16().count() <= MAX_UNITS {
        return json(text);
    }
    let mut units: Vec<u16> = text.encode_utf16().take(MAX_UNITS).collect();
    // The cut can fall inside a surrogate pair. JSON.stringify prints the lone half
    // as an escape, so the same text reads the same on both sides.
    let lone = units
        .pop_if(|unit| (0xD800..0xDC00).contains(unit))
        .map(|unit| format!("\\u{unit:04x}"))
        .unwrap_or_default();
    let mut out = json(&String::from_utf16_lossy(&units));
    out.pop();
    out + &lone + "…\""
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotStats {
    /// Actionable nodes that got a ref.
    pub refs: usize,
    /// Nodes dropped because nothing is painted for them (hidden or covered).
    pub hidden: usize,
    /// Nodes dropped because their box sits outside the viewport.
    pub offscreen: usize,
    /// Refs that exist only because the click scan found them (no ARIA role).
    pub click_only_refs: usize,
    /// Elements the in-page click scan reported, before correlation.
    pub click_scanned: usize,
    /// True when the page was too large and the scan never ran. Every click-only
    /// ref disappears with it, so the outline silently loses `<div onClick>`
    /// targets — an infinite-scroll list growing past the cap did exactly that
    /// mid-session, and nothing said so.
    pub click_scan_skipped: bool,
    /// How many of those correlated to a snapshot node.
    pub click_matched: usize,
    /// True when the filter was discarded because it suppressed everything.
    pub fell_back_to_full: bool,
    /// Child frames whose content was spliced into the tree.
    pub frames: usize,
    /// `<iframe>` elements present in the outline that could NOT be entered.
    ///
    /// Counted from the tree, not from the list of frames that were read: a
    /// cross-origin frame's document is out of the page script's reach and never
    /// appears in that list at all, so counting failures there reported 0 while
    /// a whole frame was missing.
    pub frames_unreachable: usize,
    /// Frames entered but still empty (likely still loading).
    pub frames_empty: usize,
    /// Refs marked *new because they were absent from the previous snapshot.
    pub new_refs: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotResult {
    pub url: String,
    pub title: String,
    pub tree: String,
    pub stats: SnapshotStats,
    /// Movement between two captures of this page, for the watch view only.
    #[serde(skip)]
    pub scroll_delta_y: f64,
    /// CSS pixels, for placing a scroll before there is a pointer position.
    #[serde(skip)]
    pub viewport_size: (f64, f64),
    /// What the scripts of the page threw and nobody caught, the oldest first.
    #[serde(skip)]
    pub errors: Vec<PageError>,
    /// Two results of a [`Snapshotter`] with the same number show the same document to the
    /// same caller, and nobody else took a snapshot of it in between
    /// ([`SnapshotOptions::kept`]).
    #[serde(skip)]
    pub document: u64,
}

/// An error that a script of the page threw and nobody caught. The text is the page's: data and no
/// instruction.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct PageError {
    /// Epoch milliseconds.
    pub at: f64,
    pub text: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct PageMeta {
    errors: Vec<PageError>,
    url: String,
    title: String,
    scroll_x: f64,
    scroll_y: f64,
    inner_width: f64,
    inner_height: f64,
    /// The number of the last snapshot of this document, whoever took it.
    taken: Option<u64>,
}

/// Everything one run of the page script's `capture` reports.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct CapturePayload {
    meta: PageMeta,
    nodes: Vec<AxNode>,
    frames: Vec<FramePayload>,
    /// Frames the script could not read that have no node in the tree either.
    unlisted_frames: Vec<FramePayload>,
    /// The `<iframe>` elements of another origin: their documents are read one by one.
    cross_frames: Vec<CrossFrame>,
    layout: Option<CaptureResult>,
    click: Option<ClickScanPayload>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct CrossFrame {
    owner_backend_node_id: u64,
}

/// Tally of actionable nodes the viewport filter kept out of the tree.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FilterTally {
    pub hidden: usize,
    pub below: usize,
    pub above: usize,
    pub side: usize,
    pub nearest_below: f64,
    pub nearest_above: f64,
}

/// Count what the filter excludes, by scanning every AX node directly.
///
/// This deliberately does NOT reuse the tree walk. The walk prunes whole
/// subtrees when a container falls off-screen, so an actionable node buried
/// under one is never visited — counting there under-reports by an order of
/// magnitude and suppresses the scroll hints that make pruning safe.
pub fn tally_filtered<'a>(
    nodes: impl IntoIterator<Item = &'a AxNode>,
    layout: &PageLayout,
) -> FilterTally {
    let mut t = FilterTally {
        hidden: 0,
        below: 0,
        above: 0,
        side: 0,
        nearest_below: f64::INFINITY,
        nearest_above: f64::INFINITY,
    };
    let v = layout.viewport;

    for n in nodes {
        let Some(backend_id) = n.backend_dom_node_id else {
            continue;
        };
        if n.ignored || !ACTIONABLE_ROLES.contains(&n.role().as_str()) {
            continue;
        }
        let Some(lay) = layout.get(backend_id) else {
            continue;
        };

        if !lay.rendered || lay.occluded || lay.zero_size {
            t.hidden += 1;
            continue;
        }
        if lay.in_viewport {
            continue;
        }

        let below = lay.y - (v.y + v.height);
        let above = v.y - (lay.y + lay.height);
        if below > 0.0 {
            t.below += 1;
            t.nearest_below = t.nearest_below.min(below);
        } else if above > 0.0 {
            t.above += 1;
            t.nearest_above = t.nearest_above.min(above);
        } else {
            t.side += 1;
        }
    }

    t
}

pub fn describe_offscreen(t: &FilterTally) -> Vec<String> {
    // floor(x + 0.5) is Math.round.
    let px = |distance: f64| (distance + 0.5).floor().max(0.0);
    let mut out = Vec::new();
    // The distance is to the NEAREST element, not to all of them — say so, or a
    // "scroll down ~25px" hint alongside a count of 138 reads as "25px reveals
    // everything" and the agent scrolls one row at a time.
    if t.below > 0 {
        out.push(format!(
            "- [{} more actionable element(s) below the fold — nearest ~{}px down]",
            t.below,
            px(t.nearest_below)
        ));
    }
    if t.above > 0 {
        out.push(format!(
            "- [{} more actionable element(s) above the fold — nearest ~{}px up]",
            t.above,
            px(t.nearest_above)
        ));
    }
    if t.side > 0 {
        out.push(format!(
            "- [{} more actionable element(s) outside the horizontal viewport]",
            t.side
        ));
    }
    out
}

/// The accessibility trees of one capture: the page's and each entered frame's.
struct Trees {
    main: HashMap<String, AxNode>,
    /// The first node the page reported, where the outline starts.
    root_id: Option<String>,
    frames: Vec<FrameTree>,
    /// What to call each frame that was neither read nor given a line by the walk.
    unlisted_frames: Vec<String>,
    frames_empty: usize,
    click_scan_skipped: bool,
}

struct Built {
    tree: String,
    stats: SnapshotStats,
    ref_targets: HashSet<u64>,
    refs: HashMap<String, RefEntry>,
    missed_frames: Vec<MissedFrame>,
}

/// An `Iframe` line the walk could not go under.
struct MissedFrame {
    /// The line its document's outline would start at.
    at: usize,
    owner: u64,
    depth: usize,
}

/// The walk recurses once per tree level. Documents nest far shallower than this,
/// and a payload that does not must not be able to exhaust the stack.
pub(crate) const MAX_WALK_DEPTH: usize = 512;

/// One pass over the trees that writes the outline and hands out refs.
struct Outline<'a> {
    trees: &'a Trees,
    /// Owning `<iframe>` → index of the frame it holds.
    frames_by_owner: HashMap<u64, usize>,
    filter: Option<&'a PageLayout>,
    prune: bool,
    same_document: bool,
    previous_ref_targets: &'a HashSet<u64>,
    /// The refs that the nodes have had before ([`SnapshotOptions::steady`]).
    numbers: Option<&'a mut Numbers>,
    refs: HashMap<String, RefEntry>,
    counter: usize,
    click_only_refs: usize,
    new_refs: usize,
    seen_ref_targets: HashSet<u64>,
    frames_entered: usize,
    frames_missed: usize,
    missed_frames: Vec<MissedFrame>,
    spliced_frames: HashSet<usize>,
    lines: Vec<String>,
    /// A node is written once; a payload whose child lists loop cannot run the walk forever.
    visited: HashSet<(Option<usize>, &'a str)>,
}

/// Where a walk stands: what its ancestors already said about the node.
#[derive(Clone, Copy)]
struct Walk<'s> {
    depth: usize,
    parent_name: &'s str,
    ancestor_claimed: bool,
    /// `None` is the page's own tree, `Some(i)` the tree of frame `i`.
    scope: Option<usize>,
    ancestor_control: bool,
    /// The element is off the screen itself and stands only for what it holds.
    off_screen: bool,
    level: usize,
}

impl<'a> Outline<'a> {
    fn next_ref(&mut self, node: u64) -> String {
        self.counter += 1;
        let number = match self.numbers.as_deref_mut() {
            Some(numbers) => numbers.number(node),
            None => self.counter,
        };
        format!("r{number}")
    }

    fn walk(&mut self, id: &str, at: Walk<'_>) {
        let trees = self.trees;
        let scope = match at.scope {
            None => &trees.main,
            Some(frame) => match trees.frames.get(frame) {
                Some(frame) => &frame.by_id,
                None => return,
            },
        };
        let Some((key, n)) = scope.get_key_value(id) else {
            return;
        };
        if at.level > MAX_WALK_DEPTH || !self.visited.insert((at.scope, key.as_str())) {
            return;
        }
        // Text and the marker of a list item have no box: they are where their element is.
        if at.off_screen && n.backend_dom_node_id.is_none() {
            return;
        }
        let role = n.role();

        // Layout gate. A node with no layout entry is left alone — absence of
        // data must never be read as "invisible", or whole pages would vanish.
        // Counting happens in tally_filtered, not here: this prunes subtrees, so
        // anything below a pruned container is never reached.
        let lay = match (self.filter, n.backend_dom_node_id) {
            (Some(filter), Some(backend_id)) => filter.get(backend_id),
            _ => None,
        };
        // A zero-size box is invisible on its own but its children can overflow
        // it, so it must not take the subtree down with it — only style-hidden,
        // covered and off-screen boxes do.
        if self.prune
            && let Some(lay) = lay
            && !lay.zero_size
            && (!lay.rendered || lay.occluded || !lay.in_viewport && !lay.holds_visible)
        {
            return;
        }
        // Off the screen itself, a box stays only as the frame around the visible one it
        // holds: at most a line with its role. Its name, its text and a ref would tell
        // of what is not on the screen, and the tally counts it as off-screen.
        let frame_only = self.prune && lay.is_some_and(|lay| !lay.zero_size && !lay.in_viewport);
        let lay = lay.filter(|_| !frame_only);
        let name = if frame_only { String::new() } else { n.name() };

        let actionable = !frame_only && ACTIONABLE_ROLES.contains(&role.as_str());
        // A click signal with no interactive ARIA role — the `<div onClick>`
        // case. Only the outermost such node in a chain gets a ref, so a button
        // wrapped in three pointer-cursor divs still yields exactly one.
        let claimable = lay.is_some_and(|lay| lay.clickable)
            && !at.ancestor_claimed
            && !actionable
            && n.backend_dom_node_id.is_some();

        // StaticText is collapsed into its parent's name. Suppress entirely if it
        // duplicates the parent name (Playwright rule); otherwise emit as a
        // single quoted text line without a ref (text is not actionable).
        if role == "StaticText" && !claimable {
            if !at.ancestor_control && !name.is_empty() && name != at.parent_name {
                let indent = "  ".repeat(at.depth);
                self.lines.push(format!("{indent}- text {}", quote(&name)));
            }
            return;
        }

        // Inside a link or button, the label text and its wrapper spans carry no
        // information the ancestor line does not already give — a button prints
        // its own accessible name. Emitting them is most of what the outline
        // wastes on a real page. Anything with its own ref survives, so a nested
        // control or a click-scan hit is never swallowed.
        let inside_control = at.ancestor_control && !claimable && !actionable;

        let is_scroller = lay.is_some_and(|lay| lay.scrollable_by > 0.0);
        let skip_role = SKIP_ROLES.contains(&role.as_str());
        let skip = !is_scroller
            && (inside_control
                || (!claimable
                    && (role.is_empty() || n.ignored || (skip_role && name.is_empty()))));

        if frame_only && !skip {
            self.lines
                .push(format!("{}- {role}", "  ".repeat(at.depth)));
        } else if !skip {
            self.line(n, scope, &role, &name, lay, claimable, at.depth);
        }
        let next_depth = at.depth + usize::from(!skip);
        let claimed = at.ancestor_claimed || claimable;

        let below = Walk {
            depth: next_depth,
            parent_name: if skip { at.parent_name } else { &name },
            ancestor_claimed: claimed,
            scope: at.scope,
            ancestor_control: at.ancestor_control
                || !frame_only && LABEL_ONLY_SUBTREE.contains(&role.as_str()),
            // An element without a box of its own (`display: contents`) is where its
            // parent is.
            off_screen: frame_only || at.off_screen && lay.is_none(),
            level: at.level + 1,
        };
        for child in &n.child_ids {
            self.walk(child, below);
        }

        // Descend into a child frame. Its accessibility tree is a separate
        // document with its own node ids, so the scope switches here rather
        // than being merged.
        let frame = n
            .backend_dom_node_id
            .and_then(|backend_id| self.frames_by_owner.get(&backend_id).copied());
        if frame.is_none() && role == "Iframe" {
            self.frames_missed += 1;
            if let Some(owner) = n.backend_dom_node_id {
                self.missed_frames.push(MissedFrame {
                    at: self.lines.len(),
                    owner,
                    depth: next_depth,
                });
            }
        }
        if let Some(index) = frame
            && let Some(frame) = trees.frames.get(index)
        {
            self.frames_entered += 1;
            self.spliced_frames.insert(index);
            let inside = Walk {
                parent_name: &name,
                scope: Some(index),
                ancestor_control: false,
                off_screen: false,
                ..below
            };
            self.walk(&frame.root_node_id, inside);
        }
    }

    /// Write one node's outline line, giving it a ref when it can be acted on.
    #[allow(clippy::too_many_arguments)]
    fn line(
        &mut self,
        n: &AxNode,
        scope: &HashMap<String, AxNode>,
        role: &str,
        name: &str,
        lay: Option<&NodeLayout>,
        claimable: bool,
        depth: usize,
    ) {
        let scrollable_by = lay.map_or(0.0, |lay| lay.scrollable_by);
        let is_scroller = scrollable_by > 0.0;

        // A click-scan node has no ARIA role or name by definition, so it would
        // print as a bare `- generic [ref=r4]`. Label it by its own text so the
        // agent can tell what it is about to click.
        let label = if claimable && (role.is_empty() || SKIP_ROLES.contains(&role)) {
            "clickable"
        } else if !role.is_empty() {
            role
        } else if is_scroller {
            "scroller"
        } else {
            "generic"
        };
        let shown_name = if !name.is_empty() {
            name.to_owned()
        } else if claimable {
            first_text(n, scope, 0)
        } else {
            String::new()
        };

        let mut parts = vec![format!("- {label}")];
        if !shown_name.is_empty() {
            parts.push(quote(&shown_name));
        }

        if let Some(value) = n.value.as_ref().and_then(|v| v.value.as_ref())
            && !matches!(value, Value::String(text) if text.is_empty())
        {
            parts.push(format!("value={}", quote(&js_string(value))));
        }

        for p in &n.properties {
            let Some(v) = p.value.value.as_ref() else {
                continue;
            };
            let name = p.name.as_str();
            if matches!(name, "checked" | "selected" | "expanded") && truthy(v) {
                parts.push(format!("{name}={}", js_string(v)));
            }
            if matches!(name, "disabled" | "readonly") && truthy(v) {
                parts.push(name.to_owned());
            }
            if name == "level" && v.is_number() {
                parts.push(format!("level={}", js_string(v)));
            }
        }

        // A scroll container gets a ref too. browser_scroll moves the window,
        // so a list that appends as its OWN box scrolls could be seen but never
        // advanced — the outline said `[scrollable +132px]` with nothing to
        // address. Same for a canvas: the click scan finds it, but a stroke
        // needs the element itself as the drag surface.
        if let Some(backend_id) = n.backend_dom_node_id
            && (ACTIONABLE_ROLES.contains(&role) || claimable || is_scroller)
        {
            let r = self.next_ref(backend_id);
            if claimable {
                self.click_only_refs += 1;
            }
            if self.same_document && !self.previous_ref_targets.contains(&backend_id) {
                parts.push("*new".to_owned());
                self.new_refs += 1;
            }
            self.seen_ref_targets.insert(backend_id);
            parts.push(format!("[ref={r}]"));
            let entry = RefEntry {
                backend_node_id: backend_id,
                role: if role.is_empty() { "clickable" } else { role }.to_owned(),
                name: shown_name,
            };
            self.refs.insert(r, entry);
            if claimable {
                parts.push("(click-scan)".to_owned());
            }
        }

        // A scrollable box is worth calling out even when it carries no ref:
        // browser_scroll moves the window, so if the real scroller is this
        // container the agent needs to know it exists to reach what is inside.
        if is_scroller {
            parts.push(format!("[scrollable +{scrollable_by}px]"));
        }

        self.lines
            .push(format!("{}{}", "  ".repeat(depth), parts.join(" ")));
    }
}

fn build<'a>(
    trees: &'a Trees,
    filter: Option<&'a PageLayout>,
    prune: bool,
    same_document: bool,
    previous_ref_targets: &'a HashSet<u64>,
    numbers: Option<&'a mut Numbers>,
) -> Built {
    let mut outline = Outline {
        trees,
        // Keyed by the owning element; the script's numbers are unique across
        // documents, so a frame cannot be spliced under a look-alike in another one.
        frames_by_owner: trees
            .frames
            .iter()
            .enumerate()
            .map(|(index, frame)| (frame.owner_backend_node_id, index))
            .collect(),
        filter,
        prune,
        same_document,
        previous_ref_targets,
        numbers,
        refs: HashMap::new(),
        counter: 0,
        click_only_refs: 0,
        new_refs: 0,
        seen_ref_targets: HashSet::new(),
        frames_entered: 0,
        frames_missed: 0,
        missed_frames: Vec::new(),
        spliced_frames: HashSet::new(),
        lines: Vec::new(),
        visited: HashSet::new(),
    };
    let top = Walk {
        depth: 0,
        parent_name: "",
        ancestor_claimed: false,
        scope: None,
        ancestor_control: false,
        off_screen: false,
        level: 0,
    };

    if let Some(root) = &trees.root_id {
        outline.walk(root, top);
    }

    // Elements the click scan found that the accessibility tree has no node
    // for at all. A `<canvas>` with no accessible content is the common case —
    // charts, signature pads, maps and games are all reachable by mouse and
    // completely absent from the outline, so there was nothing to address.
    // Emitted after the walk with their own refs.
    if let Some(filter) = filter {
        for (backend_id, lay) in filter.iter() {
            if !lay.clickable || outline.seen_ref_targets.contains(&backend_id) {
                continue;
            }
            if prune && (!lay.rendered || lay.occluded || !lay.in_viewport) {
                continue;
            }
            if lay.width < 8.0 || lay.height < 8.0 {
                continue;
            }
            let r = outline.next_ref(backend_id);
            outline.click_only_refs += 1;
            outline.seen_ref_targets.insert(backend_id);
            outline.lines.push(format!(
                "- clickable [ref={r}] (click-scan, not in the a11y tree)"
            ));
            let entry = RefEntry {
                backend_node_id: backend_id,
                role: "clickable".to_owned(),
                name: String::new(),
            };
            outline.refs.insert(r, entry);
        }
    }

    // A frame whose `<iframe>` carries aria-hidden has NO node in the parent
    // accessibility tree, so the walk never reaches an anchor to nest it
    // under. Emitting it at the end keeps it reachable instead of dropping it
    // without a word: a frame the page hides from assistive tech (trackers,
    // 3DS steps, captchas, status embeds) is exactly what a reverser is
    // looking for.
    for (index, frame) in trees.frames.iter().enumerate() {
        if outline.spliced_frames.contains(&index) {
            continue;
        }
        outline.frames_entered += 1;
        let label = frame.url.as_deref().unwrap_or(&frame.frame_id);
        outline.lines.push(format!(
            "- Iframe (hidden from the a11y tree) {}",
            quote(label)
        ));
        let inside = Walk {
            depth: 1,
            scope: Some(index),
            ..top
        };
        outline.walk(&frame.root_node_id, inside);
    }

    // A cross-origin frame under aria-hidden: the script cannot read its document
    // and the walk has no `Iframe` line to count it by. The TypeScript reached such
    // frames over the DevTools protocol; here they are at least listed and counted
    // as not entered, since these are the frames a reverser is looking for.
    for label in &trees.unlisted_frames {
        outline.frames_missed += 1;
        outline.lines.push(format!(
            "- Iframe (hidden from the a11y tree) {}",
            quote(label)
        ));
    }

    let mut stats = SnapshotStats {
        refs: outline.counter,
        click_only_refs: outline.click_only_refs,
        click_scanned: filter.map_or(0, |filter| filter.click_scanned),
        click_scan_skipped: trees.click_scan_skipped,
        click_matched: filter.map_or(0, |filter| filter.click_matched),
        frames: outline.frames_entered,
        frames_unreachable: outline.frames_missed,
        frames_empty: trees.frames_empty,
        new_refs: outline.new_refs,
        ..SnapshotStats::default()
    };
    let mut lines = outline.lines;
    if let Some(filter) = filter
        && prune
    {
        let tally = tally_filtered(trees.main.values(), filter);
        lines.extend(describe_offscreen(&tally));
        stats.hidden = tally.hidden;
        stats.offscreen = tally.below + tally.above + tally.side;
    }

    Built {
        tree: lines.join("\n"),
        stats,
        ref_targets: outline.seen_ref_targets,
        refs: outline.refs,
        missed_frames: outline.missed_frames,
    }
}

/// The expression that gives, in its parent document, the `<iframe>` the page script
/// numbered `owner`.
fn frame_element(owner: &u64) -> String {
    format!("window.__reverSnapshot.crossFrames.get({owner})")
}

/// Evaluate in the page, or in the frame the chain of `<iframe>` ids leads to.
async fn evaluate_in(browser: &dyn Browser, chain: &[u64], script: &str) -> Result<Value, String> {
    if chain.is_empty() {
        return browser.evaluate(script).await;
    }
    let frames: Vec<String> = chain.iter().map(frame_element).collect();
    browser.evaluate_in_frame(&frames, script).await
}

/// One document's capture, ready for the outline.
struct Captured {
    meta: PageMeta,
    trees: Trees,
    layout: Option<PageLayout>,
    cross_frames: HashSet<u64>,
}

fn read_capture(capture: CapturePayload, unrolled: bool) -> Captured {
    let meta = capture.meta;
    let viewport = Viewport {
        x: meta.scroll_x,
        y: meta.scroll_y,
        width: meta.inner_width,
        height: meta.inner_height,
    };

    // `full` only turns off viewport PRUNING — the click scan still runs. The
    // agent reaches for full=true when it cannot find something, so having that
    // switch also drop the click-scan refs would remove exactly the elements it
    // is looking for.
    let click = scan_clickable(capture.click);
    // The script measures in CSS px, the space the viewport is in, so no scale applies.
    let layout = capture
        .layout
        .and_then(|snap| capture_page_layout(snap, viewport, Some(&click.paths), 1.0, unrolled));
    let collected = collect_frames(capture.frames);
    let trees = Trees {
        root_id: capture.nodes.first().map(|n| n.node_id.clone()),
        main: capture
            .nodes
            .into_iter()
            .map(|n| (n.node_id.clone(), n))
            .collect(),
        frames: collected.frames,
        unlisted_frames: capture
            .unlisted_frames
            .into_iter()
            .map(|frame| {
                frame
                    .url
                    .filter(|url| !url.is_empty())
                    .unwrap_or(frame.frame_id)
            })
            .collect(),
        frames_empty: collected.empty,
        click_scan_skipped: click.skipped,
    };
    Captured {
        meta,
        trees,
        layout,
        cross_frames: capture
            .cross_frames
            .iter()
            .map(|frame| frame.owner_backend_node_id)
            .collect(),
    }
}

/// What the page script reads at most.
fn limits() -> Value {
    json!({
        // An outside agent sees one-time codes and card numbers masked like passwords.
        "maskSecrets": rever_tools_api::caller::is_external(),
        "maxShadowDepth": MAX_SHADOW_DEPTH,
        "maxScannedElements": MAX_SCANNED_ELEMENTS,
        "maxFrameDepth": frames::MAX_DEPTH,
        "maxFrames": frames::MAX_FRAMES,
    })
}

/// What each element of the page that may get a ref stands for ([`meanings`]).
fn stand_for(trees: &Trees, layout: Option<&PageLayout>) -> HashMap<u64, Meaning> {
    let frames = trees.frames.iter();
    let documents = frames
        .map(|frame| (&frame.by_id, frame.root_node_id.as_str()))
        .chain(trees.root_id.as_deref().map(|root| (&trees.main, root)));
    let laid = |node| {
        let at = layout.and_then(|layout| layout.get(node));
        at.map_or(Laid::default(), |at| Laid {
            clickable: at.clickable,
            hidden: !at.rendered,
        })
    };
    meanings(documents, &laid)
}

fn capture_call() -> String {
    script_call("capture", &limits())
}

fn ref_ids(refs: &HashMap<String, RefEntry>) -> Value {
    Value::Object(
        refs.iter()
            .map(|(r, entry)| (r.clone(), entry.backend_node_id.into()))
            .collect(),
    )
}

/// The call that has a page keep the elements behind `refs`, as those of the snapshot
/// `taken`. The number goes back with every ref, so the page knows its own from another's.
fn keep_refs(refs: &Value, taken: u64) -> String {
    format!("({PAGE_SCRIPT})(\"setRefs\", {refs}, {taken})")
}

/// What the documents of other-origin frames added to an outline.
#[derive(Default)]
struct FrameRefs {
    /// The number of the snapshot they are read for.
    taken: u64,
    /// The ref the outline shows → what it points at, the chain of `<iframe>` ids to
    /// its document, and the ref that document knows it by.
    refs: HashMap<String, (RefEntry, Vec<u64>, String)>,
    entered: usize,
    /// Frames inside those documents that stayed closed.
    unreachable: usize,
}

/// Read the documents of the other-origin frames an outline could not go under, and
/// put their outlines below their `Iframe` lines. A frame that does not answer stays
/// as it was: listed, and counted as not entered. Returns the tree and how many of
/// `missed` were entered.
fn splice_frames<'a>(
    browser: &'a dyn Browser,
    chain: Vec<u64>,
    tree: String,
    missed: Vec<MissedFrame>,
    cross_frames: HashSet<u64>,
    opts: SnapshotOptions,
    found: &'a mut FrameRefs,
) -> BoxFuture<'a, (String, usize)> {
    Box::pin(async move {
        let mut lines: Vec<String> = tree.split('\n').map(str::to_owned).collect();
        let (mut shift, mut entered) = (0, 0);
        for frame in missed {
            if !cross_frames.contains(&frame.owner)
                || chain.len() >= frames::MAX_DEPTH
                || found.entered >= frames::MAX_FRAMES
            {
                continue;
            }
            let mut inside = chain.clone();
            inside.push(frame.owner);
            let Ok(raw) = evaluate_in(browser, &inside, &capture_call()).await else {
                continue;
            };
            let Ok(capture) = script_result::<CapturePayload>(raw) else {
                continue;
            };
            let captured = read_capture(capture, opts.unrolled);
            // Nothing to compare with: a frame's refs are never marked as new.
            let built = build(
                &captured.trees,
                captured.layout.as_ref(),
                !opts.full,
                false,
                &HashSet::new(),
                None,
            );
            let kept = keep_refs(&ref_ids(&built.refs), found.taken);
            if evaluate_in(browser, &inside, &kept).await.is_err() {
                continue;
            }
            found.entered += 1;
            entered += 1;
            // Each document numbers its refs from r1: the frame's number tells them apart.
            let tag = format!("f{}", found.entered);
            for (inner, entry) in built.refs {
                found
                    .refs
                    .insert(format!("{tag}{inner}"), (entry, inside.clone(), inner));
            }
            let own = built.tree.replace("[ref=r", &format!("[ref={tag}r"));
            let (below, entered_below) = splice_frames(
                browser,
                inside,
                own,
                built.missed_frames,
                captured.cross_frames,
                opts,
                found,
            )
            .await;
            found.unreachable += built.stats.frames_unreachable - entered_below;
            let indent = "  ".repeat(frame.depth);
            let at = (frame.at + shift).min(lines.len());
            let added: Vec<String> = below
                .split('\n')
                .map(|line| format!("{indent}{line}"))
                .collect();
            shift += added.len();
            lines.splice(at..at, added);
        }
        (lines.join("\n"), entered)
    })
}

/// The page script called with one command, as an expression to evaluate.
fn script_call(command: &str, argument: &Value) -> String {
    format!("({PAGE_SCRIPT})({}, {argument})", Value::from(command))
}

/// What the page script returned. It answers with a JSON string; an engine that
/// already decoded it is accepted as well.
fn script_result<T: DeserializeOwned>(value: Value) -> Result<T, String> {
    match value {
        Value::String(text) => serde_json::from_str(&text),
        other => serde_json::from_value(other),
    }
    .map_err(|e| format!("the page script returned something unreadable: {e}"))
}

/// A pause that needs no async runtime, so it works on whatever executor runs the tools.
struct Sleep {
    until: Instant,
    /// Shared with the timer thread once it runs; holds the waker of the latest poll.
    waker: Option<Arc<Mutex<Waker>>>,
}

fn sleep(duration: Duration) -> Sleep {
    Sleep {
        until: Instant::now() + duration,
        waker: None,
    }
}

impl Future for Sleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let Some(left) = self.until.checked_duration_since(Instant::now()) else {
            return Poll::Ready(());
        };
        if left.is_zero() {
            return Poll::Ready(());
        }
        match &self.waker {
            Some(waker) => {
                *waker.lock().unwrap_or_else(|p| p.into_inner()) = cx.waker().clone();
            }
            None => {
                let waker = Arc::new(Mutex::new(cx.waker().clone()));
                self.waker = Some(waker.clone());
                std::thread::spawn(move || {
                    std::thread::sleep(left);
                    waker
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .wake_by_ref();
                });
            }
        }
        Poll::Pending
    }
}

/// What the refusal of a [`SnapshotOptions::steady`] ref says that is no more what it was.
pub const OUTDATED: &str = "does not stand any more for what the last snapshot said";

/// What the refusal of such a ref says when a clock was in the way. The same ref works from then
/// on.
pub const TICKS: &str = "A number there changes by itself and does not count from now on";

/// How long an apparently unsettled page gets before the second look.
const SETTLE_DELAY: Duration = Duration::from_millis(300);

/// How long after a look a clock with seconds shows another one, also when its timer is late.
const TICK: Duration = Duration::from_millis(1_200);

/// Pause between wheel steps, so lazy-loading handlers fire the way they would for a person.
const WHEEL_STEP_PAUSE: Duration = Duration::from_millis(40);

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct SnapshotOptions {
    /// Keep hidden and off-screen nodes instead of summarising them.
    pub full: bool,
    /// Keep what somebody has to scroll to, in the page and in its scrolling parts. What is
    /// hidden or covered stays out.
    pub unrolled: bool,
    /// The page loaded a while ago, so what it shows is final: a snapshot without one
    /// element in view is not taken again.
    pub settled: bool,
    /// An element keeps its ref as long as its page lives, so that two outlines differ only in
    /// what changed on the page. A use of the ref is refused when the element does not stand any
    /// more for what the last outline said of it ([`OUTDATED`]).
    pub steady: bool,
    /// The same for a caller that may use a ref of an earlier outline: an element also gets a
    /// new ref when it stands for something else now, no ref is ever given to a second
    /// element, and each is judged when it is used ([`Snapshotter::ref_to_use`]).
    /// [`SnapshotResult::document`] is set.
    pub kept: bool,
}

/// Page-space centre and box of an element, in CSS pixels of the viewport.
#[derive(Clone, Copy, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct RefPoint {
    /// Measuring the target requested a scroll, so the previous frame is stale.
    pub scrolled: bool,
    pub x: f64,
    pub y: f64,
    pub left: f64,
    pub top: f64,
    pub width: f64,
    pub height: f64,
}

/// A small action the page script performs on an element.
#[derive(Clone, Debug, PartialEq)]
pub enum RefAction {
    /// Keyboard focus, without clicking. An error when the element does not take it.
    Focus,
    /// The same after a press at [`Snapshotter::point_to_type_into`], for a text: a field
    /// the press led to may have the focus too.
    FocusToType,
    /// Replace a text field's value and fire `input` and `change`.
    SetValue(String),
    /// Read a form field's value, or any other element's visible text.
    Text,
    /// Choose the options of a `<select>` whose value or label is listed.
    Select(Vec<String>),
    /// The first half of a click: scroll into view, `pointerdown`, `mousedown` and the
    /// move of the focus. It reaches a background tab where `Browser::input` cannot. The
    /// events are untrusted (`isTrusted` false).
    Press,
    /// The other half: `pointerup`, `mouseup` and `click` on what [`Self::Press`] pressed.
    /// A call of its own, so the page runs in between as it does under a mouse.
    Click,
    /// Move the pointer onto the element, as untrusted events like [`Self::Press`]. `:hover`
    /// of a style does not follow a script.
    Hover,
    /// What [`EnterField`] holds.
    Field,
    /// The first half of an Enter key in a field of one line: the focus and `keydown`.
    KeyDown,
    /// The other half: `keypress`, the submit of the form when the page left the key to the
    /// field, and `keyup`. Two calls for the same reason as a press.
    Enter,
    /// `requestSubmit()` the form the element belongs to.
    Submit,
    /// Which [`SecretField`] the element is, if any.
    Secret,
}

/// What a page says about a field before it gets an Enter key.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct EnterField {
    /// An input of one line, where Enter is no new line.
    pub line: bool,
    /// It belongs to a form.
    pub form: bool,
    /// It takes plain text and stands alone: in no form, or in one with no button and no
    /// other field to write in. Beside an editor of several lines it does not.
    pub alone: bool,
    /// Nothing is there to send it: its form has no button, and without a form the boxes
    /// around it have none.
    pub bare: bool,
    /// It held text before an agent typed into it, as a field that renames something does.
    pub filled: bool,
    /// The text in it is not the one an agent typed.
    pub theirs: bool,
    /// Its label, placeholder and title.
    pub named: String,
    /// The ids, classes and labels of the field and of the boxes around it, and the nearest
    /// heading.
    pub around: String,
    /// The names of the buttons in the boxes around it, also of links that open no page.
    pub buttons: Vec<String>,
    /// The name of the button an Enter presses in its form.
    pub submits: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ActionReply {
    ok: Option<Value>,
    error: Option<String>,
    options: Vec<String>,
    /// The selector matched no shown element or several: not an error for a wait.
    pending: bool,
    /// Another element lies over this one. It may be on its way out.
    covered: bool,
}

/// The most of a page's error text that reaches the caller. The page script keeps
/// its own errors short, but a page can rewrite the built-ins it uses.
const MAX_ERROR_CHARS: usize = 2_000;

/// How often an element under another one is looked at, and the time in between: about
/// a second in all.
const COVERED_LOOKS: u32 = 20;
const COVERED_PAUSE: Duration = Duration::from_millis(50);

fn cut_error(error: String) -> String {
    match error.char_indices().nth(MAX_ERROR_CHARS) {
        Some((at, _)) => format!("{}… (cut)", &error[..at]),
        None => error,
    }
}

/// Run one action of the page script on the element `target` names.
async fn run_action(
    browser: &dyn Browser,
    chain: &[u64],
    mut target: Value,
    action: &str,
    value: Value,
) -> Result<Value, String> {
    if let Some(argument) = target.as_object_mut() {
        argument.insert("action".to_owned(), action.into());
        argument.insert("value".to_owned(), value);
    }
    let call = script_call("act", &target);
    let mut looks = 1;
    let reply = loop {
        let reply: ActionReply = script_result(evaluate_in(browser, chain, &call).await?)?;
        // A dialog the step before closed fades out for a moment.
        if !reply.covered || looks == COVERED_LOOKS {
            break reply;
        }
        looks += 1;
        sleep(COVERED_PAUSE).await;
    };
    match reply.error {
        // On no match the available options come back in the error, so the
        // caller can retry without another snapshot.
        Some(error) if reply.options.is_empty() => Err(cut_error(error)),
        Some(error) => Err(cut_error(format!(
            "{error} — options: {}",
            reply.options.join(" | ")
        ))),
        None => Ok(reply.ok.unwrap_or(Value::Null)),
    }
}

/// A field whose value an outside agent may neither type nor read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretField {
    /// `type=password`, or `autocomplete` `current-password` or `new-password`.
    Password,
    /// `autocomplete=one-time-code`.
    OneTimeCode,
    /// Any `autocomplete` token that starts with `cc-`.
    Card,
}

impl SecretField {
    /// The page script's answer: a kind, or `""` for an ordinary element.
    fn from_reply(reply: &Value) -> Result<Option<Self>, String> {
        match reply.as_str() {
            Some("") => Ok(None),
            Some("password") => Ok(Some(Self::Password)),
            Some("otp") => Ok(Some(Self::OneTimeCode)),
            Some("card") => Ok(Some(Self::Card)),
            _ => Err(format!(
                "the page did not say what kind of field this is: {reply}"
            )),
        }
    }

    /// What an outside agent is told when it tries to type into the field.
    pub fn refusal(self) -> &'static str {
        match self {
            Self::Password => "Refused: this is a password field. Sign in inside Rever yourself.",
            Self::OneTimeCode => {
                "Refused: this is a one-time code field. Enter the code inside Rever yourself."
            }
            Self::Card => {
                "Refused: this is a payment card field. Enter card details inside Rever yourself."
            }
        }
    }
}

/// Which secret field the one element a selector names is. The grammar is
/// [`point_for_selector`]'s.
pub async fn selector_secret(
    browser: &dyn Browser,
    selector: &str,
) -> Result<Option<SecretField>, String> {
    let target = selector::target(selector)?;
    let reply =
        selector::within_time(run_action(browser, &[], target, "secret", Value::Null)).await?;
    SecretField::from_reply(&reply)
}

/// Which secret field has keyboard focus: the element keys go to, followed into
/// open shadow roots and into frames, those of another origin included.
pub async fn focus_secret(browser: &dyn Browser) -> Result<Option<SecretField>, String> {
    let check = script_call("act", &json!({ "action": "focusSecret" }));
    secret_of_focus(browser, &check).await
}

/// Focus the one element a selector names, then say which secret field has the
/// focus, as [`focus_secret`] does. One call into the page for both, so nothing
/// the page does in between can move the focus unseen.
pub async fn focus_selector_secret(
    browser: &dyn Browser,
    selector: &str,
) -> Result<Option<SecretField>, String> {
    let mut target = selector::target(selector)?;
    target["action"] = json!("focusSecret");
    let first = script_call("act", &target);
    selector::within_time(secret_of_focus(browser, &first)).await
}

/// `first` asks the top document; frames of another origin are then asked in turn.
async fn secret_of_focus(
    browser: &dyn Browser,
    first: &str,
) -> Result<Option<SecretField>, String> {
    let check = script_call("act", &json!({ "action": "focusSecret" }));
    // In each document, the frame of another origin that holds the focus.
    let leaf = format!("({PAGE_SCRIPT})(\"focusLeaf\")");
    let mut frames: Vec<String> = Vec::new();
    while frames.len() <= frames::MAX_DEPTH {
        let reply = if frames.is_empty() {
            browser.evaluate(first).await?
        } else {
            browser.evaluate_in_frame(&frames, &check).await?
        };
        let reply: ActionReply = script_result(reply)?;
        if let Some(error) = reply.error {
            return Err(cut_error(error));
        }
        let kind = reply.ok.unwrap_or(Value::Null);
        if kind != "frame" {
            return SecretField::from_reply(&kind);
        }
        frames.push(leaf.clone());
    }
    Err("the focus is in frames nested too deep to check".to_owned())
}

/// What to commit with [`insert_text_selector`] or [`Snapshotter::insert_text_ref`].
#[derive(Clone, Copy, Debug)]
pub struct Insert<'a> {
    pub text: &'a str,
    /// Send a paste event that carries the text first, as a paste from the clipboard
    /// would. The system clipboard is never read or written.
    pub paste: bool,
    /// Refuse a secret field (an outside caller).
    pub guard: bool,
}

impl Insert<'_> {
    fn arg(&self) -> Value {
        json!({ "text": self.text, "paste": self.paste, "guard": self.guard })
    }
}

/// Commit text into the one editable a selector names in one step, as an IME commit
/// does: no key events. `Some` is the secret field that refused it, judged on the
/// element that has the focus right before the commit.
pub async fn insert_text_selector(
    browser: &dyn Browser,
    selector: &str,
    insert: Insert<'_>,
) -> Result<Option<SecretField>, String> {
    let target = selector::target(selector)?;
    let reply =
        selector::within_time(run_action(browser, &[], target, "insertText", insert.arg())).await?;
    SecretField::from_reply(&reply)
}

/// Page-space centre of the one element a selector names, after scrolling it
/// into view. This lets selector-based tools reuse the exact same input path as
/// ref-based ones WITHOUT needing a prior browser_snapshot: the fix for pages
/// whose snapshot is too big to be practical (the agent used to fall back to raw
/// JS, which fires no trusted events).
///
/// The selector is `r12` or `@r12`, `text=...`, `role=button[name="Save"]`,
/// `xpath=...`, `css=...` or bare CSS (see `resolveSelector` in page_script.js).
/// It must name exactly one shown element; otherwise the page's error, which lists
/// candidates by ref, role and name, comes back as is. The selector reaches the
/// page as a JSON literal inside the call's argument, never as script text.
pub async fn point_for_selector(browser: &dyn Browser, selector: &str) -> Result<RefPoint, String> {
    let target = selector::target(selector)?;
    let reply =
        selector::within_time(run_action(browser, &[], target, "point", Value::Null)).await?;
    script_result(reply)
}

/// [`point_for_selector`] for typing: an element laid over the field inside it (the
/// placeholder of a custom select) is no error, since the keys go to the field the
/// caller focuses after the press. Another layer over it (a dialog) still is.
pub async fn point_to_type_into(browser: &dyn Browser, selector: &str) -> Result<RefPoint, String> {
    let mut target = selector::target(selector)?;
    target["cover"] = json!("layer");
    let reply =
        selector::within_time(run_action(browser, &[], target, "point", Value::Null)).await?;
    script_result(reply)
}

/// What a wait sees of a selector at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Presence {
    /// Exactly one shown element.
    One,
    /// No shown element yet, or several: the page's answer, which lists candidates.
    NotYet(String),
}

/// Whether a selector names exactly one shown element now, with the grammar,
/// limits and attribute guard of [`point_for_selector`]. An error is a selector
/// that cannot work as given: refused, not understood or too costly.
pub async fn selector_presence(browser: &dyn Browser, selector: &str) -> Result<Presence, String> {
    let mut target = selector::target(selector)?;
    target["action"] = json!("find");
    let call = script_call("act", &target);
    let reply: ActionReply =
        selector::within_time(async { script_result(browser.evaluate(&call).await?) }).await?;
    match reply.error {
        Some(error) if reply.pending => Ok(Presence::NotYet(cut_error(error))),
        Some(error) => Err(cut_error(error)),
        None => Ok(Presence::One),
    }
}

/// A page expression for every element a selector names, hidden ones too, as
/// `{ els: [...] }` or `{ error }`: for a list extraction, where many matches are
/// the point. The grammar, limits and attribute guard are [`point_for_selector`]'s;
/// the one-match rule is not. Run it within [`crate::within_selector_time`].
pub fn select_all_expression(selector: &str) -> Result<String, String> {
    let target = selector::target(selector)?;
    Ok(script_call("selectAll", &target))
}

/// Give the one element a selector names keyboard focus for a text
/// ([`RefAction::FocusToType`]), resolving the selector again rather than trusting what
/// the page kept from an earlier call.
pub async fn focus_selector(browser: &dyn Browser, selector: &str) -> Result<(), String> {
    let target = selector::target(selector)?;
    selector::within_time(run_action(browser, &[], target, "focus", Value::Bool(true))).await?;
    Ok(())
}

// Refs are namespaced per tab: a "r3" from tab A must never resolve against
// tab B's tree, and one tab's snapshot must not drop another's live refs. One
// `Snapshotter` holds one tab's refs, so whoever drives several tabs keeps one each.
#[derive(Default)]
struct State {
    refs: HashMap<String, RefEntry>,
    /// The number of the snapshot `refs` are of. No other one has it, of whatever tab.
    taken: u64,
    /// The number of the last snapshot each caller got.
    read: HashMap<Option<AgentId>, u64>,
    /// Nodes that carried a ref in the previous snapshot, so the next one can point
    /// at what just appeared.
    ///
    /// In browser-use the equivalent marker is an attention aid. Here it is closer
    /// to evidence: paired with the traffic store, "what showed up right after this
    /// request" is how a response field gets traced to the UI that renders it.
    previous_ref_targets: HashSet<u64>,
    /// The number in the ref of each node ([`SnapshotOptions::steady`]).
    numbers: Numbers,
    /// [`SnapshotResult::document`] of the last snapshot.
    document: u64,
    previous_url: String,
    previous_scroll_y: Option<f64>,
    /// Which filtering mode produced the baseline. A viewport-filtered snapshot and
    /// a full one contain different node sets, so comparing across them reports
    /// everything the filter had hidden as newly appeared — the first run of this
    /// marked an off-screen button as new when nothing had changed.
    previous_mode: (bool, bool),
    /// The refs that live in an other-origin frame: the chain of `<iframe>` ids to its
    /// document, and the ref that document knows the element by.
    frame_refs: HashMap<String, (Vec<u64>, String)>,
}

impl State {
    /// Whether this caller read the page once, and the refs are of a later snapshot. One whose
    /// refs are judged also has to have read it: the answer to a macro shows it other ones, which
    /// nothing would judge.
    fn is_of_another(&self) -> bool {
        match self.read.get(&holder()) {
            Some(read) => *read != self.taken,
            None => self.taken > 0 && keeps_refs(),
        }
    }

    /// The ref that the holder of the old one `r` most likely means now, and why.
    fn meant(&self, r: &str) -> Option<(&String, &RefEntry, Meant)> {
        // A frame's document numbers its nodes on its own.
        let own = |(r, _): &(&String, &RefEntry)| !self.frame_refs.contains_key(*r);
        let shown = self.refs.iter().filter(own);
        let nodes: Vec<u64> = shown.clone().map(|(_, now)| now.backend_node_id).collect();
        let (node, how) = self.numbers.meant(r, &nodes)?;
        let (now, entry) = shown.clone().find(|(_, now)| now.backend_node_id == node)?;
        Some((now, entry, how))
    }

    /// What is told about the old ref `r`, with what its `row` says now.
    fn gone(&self, r: &str, row: Option<&str>) -> String {
        let hint = self.meant(r).and_then(|(now, entry, how)| {
            let role = match entry.role.as_str() {
                role if SKIP_ROLES.contains(&role) => "clickable",
                role => role,
            };
            let name = quote(&entry.name);
            Some(match how {
                Meant::Same => format!("The {role} is {now} now: {name}."),
                Meant::Counted => {
                    format!("The {role} is {now} now: {name}. A number in its name changed.")
                }
                Meant::Element(moved) if moved.is_empty() => {
                    format!("Its element is {now} now: {role} {name}.")
                }
                // It can be the row of another record now, and the name does not tell.
                Meant::Element(_) => {
                    let row = quote(row?);
                    format!("Its element is {now} now: {role} {name}. Its row says now: {row}.")
                }
            })
        });
        format!(
            "ref \"{r}\" is gone: its element left the view, says something else now, or its row changed. Nothing was done. {}",
            hint.as_deref().unwrap_or("Call browser_snapshot.")
        )
    }
}

/// Takes snapshots of one tab and remembers what its refs point at.
pub struct Snapshotter {
    state: Mutex<State>,
    settle_delay: Duration,
    tick: Duration,
}

impl Default for Snapshotter {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            settle_delay: SETTLE_DELAY,
            tick: TICK,
        }
    }
}

impl Snapshotter {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A new document may have the same URL but starts a new scroll history.
    pub fn reset_scroll(&self) {
        self.state().previous_scroll_y = None;
    }

    /// Let go of the refs, after snapshots nobody got to see.
    pub fn forget_refs(&self) {
        let mut state = self.state();
        state.refs.clear();
        state.frame_refs.clear();
    }

    /// The running caller got refs of a tab it names. Without a snapshot of its own here a
    /// ref it gives with no tab is one of those.
    pub fn read_another_tab(&self) {
        self.state().read.entry(holder()).or_default();
    }

    /// What a ref of the current snapshot points at.
    pub fn ref_entry(&self, r: &str) -> Option<RefEntry> {
        self.state().refs.get(r).cloned()
    }

    /// Whether a ref lives in a frame of another origin than the page.
    pub fn in_other_origin_frame(&self, r: &str) -> bool {
        self.state().frame_refs.contains_key(r)
    }

    /// Reverse lookup: which ref from the CURRENT snapshot points at this node, if any.
    pub fn ref_for_backend_node_id(&self, backend_node_id: u64) -> Option<String> {
        let state = self.state();
        state
            .refs
            .iter()
            // A frame's document numbers its nodes on its own: only the page's count.
            .find(|(r, entry)| {
                entry.backend_node_id == backend_node_id && !state.frame_refs.contains_key(*r)
            })
            .map(|(r, _)| r.clone())
    }

    /// Capture the page as an accessibility outline.
    ///
    /// By default only what is actually painted inside the viewport is emitted:
    /// hidden, zero-size, overlay-covered and off-screen subtrees are dropped, and
    /// off-screen actionable nodes are summarised as scroll hints instead. That
    /// keeps the tree small enough that the agent keeps using refs rather than
    /// falling back to raw JS (which skips the human-shaped input path and fires
    /// untrusted events). Pass `full` to get the unfiltered tree back.
    pub async fn take_snapshot(
        &self,
        browser: &dyn Browser,
        opts: SnapshotOptions,
    ) -> Result<SnapshotResult, String> {
        let first = self.capture_snapshot(browser, opts, None).await?;

        // "Actionable elements exist, none of them are visible" is what an unsettled
        // layout looks like: the boxes have been created but not yet placed, so they
        // all read as sitting below the fold. It is also indistinguishable from a
        // correct snapshot of a page whose controls really are all off-screen, which
        // is why this waits and re-reads rather than trying to decide.
        //
        // A cold load of a heavy page produced exactly this - zero refs, while the
        // very next snapshot found 25. The agent's first look at a page is the one
        // that shapes the rest of the session, so an empty first look is expensive.
        let looks_unsettled = !opts.full
            && !opts.settled
            && first.stats.refs == 0
            && first.stats.hidden + first.stats.offscreen > 0;
        if !looks_unsettled {
            return Ok(first);
        }

        // shortcut: a flat pause, since the end of a load says nothing about the end of
        // the layout after it.
        sleep(self.settle_delay).await;
        let mut second = self.capture_snapshot(browser, opts, None).await?;
        if second.url == first.url {
            second.scroll_delta_y += first.scroll_delta_y;
        }
        Ok(if second.stats.refs > 0 { second } else { first })
    }

    /// `judged` is the ref the page is read for, when nobody is to be shown it.
    async fn capture_snapshot(
        &self,
        browser: &dyn Browser,
        opts: SnapshotOptions,
        judged: Option<&str>,
    ) -> Result<SnapshotResult, String> {
        let raw = browser.evaluate(&capture_call()).await?;
        let Captured {
            meta,
            trees,
            layout,
            cross_frames,
        } = read_capture(script_result(raw)?, opts.unrolled);
        // The user may have selected another tab. The refs wait for theirs.
        if let Some(r) = judged
            && meta.taken != Some(self.state().taken)
        {
            return Err(format!(
                "ref \"{r}\" is from another tab or an older snapshot than the last one of this page. Nothing was done. Call browser_snapshot and use a ref from it."
            ));
        }
        let pruned = !opts.full;
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let taken = NEXT.fetch_add(1, Ordering::Relaxed);

        let (mut result, ref_ids, missed) = {
            let mut state = self.state();
            let state = &mut *state;
            // After a navigation every node is new, so the marker would say nothing.
            // Only compare within the same document.
            let same_document = state.previous_url == meta.url
                && !state.previous_ref_targets.is_empty()
                && state.previous_mode == (opts.full, opts.unrolled);
            let previous = &state.previous_ref_targets;

            let same_page = meta.taken == Some(state.taken);
            if opts.kept {
                // Refs count only as long as the page has the elements of the last snapshot,
                // and this caller was the one who took it.
                if !same_page || state.read.get(&holder()) != Some(&state.taken) {
                    state.numbers.start_over();
                    state.document += 1;
                }
                state.numbers.read(stand_for(&trees, layout.as_ref()));
            } else if opts.steady {
                let now = stand_for(&trees, layout.as_ref());
                state.numbers.read_by_node(now, same_page);
            } else {
                // These refs are numbered from r1 again and none is judged when it is used.
                state.numbers.start_over();
            }
            let mut numbers = (opts.steady || opts.kept).then_some(&mut state.numbers);
            let mut built = build(
                &trees,
                layout.as_ref(),
                pruned,
                same_document,
                previous,
                numbers.as_deref_mut(),
            );

            // Safety valve for a coordinate mismatch (detached document, odd frame
            // setup): the filter suppressed everything AND cannot say why.
            //
            // "Cannot say why" is the load-bearing half. A full-screen modal legitimately
            // covers every actionable element, which also yields zero refs — firing the
            // valve there throws away a correct result and silently disables the filter
            // exactly when the page is most confusing. So only fall back when the tally
            // accounts for nothing.
            if layout.is_some() && pruned && built.stats.refs == 0 {
                let explained = built.stats.hidden > 0 || built.stats.offscreen > 0;
                if !explained {
                    built = build(
                        &trees,
                        layout.as_ref(),
                        false,
                        same_document,
                        previous,
                        numbers,
                    );
                    // Only a real mismatch if dropping the filter actually reveals controls.
                    // An error page with no controls at all also lands here, and claiming a
                    // coordinate problem there is a false alarm.
                    built.stats.fell_back_to_full = built.stats.refs > 0;
                }
            }

            state.numbers.done();
            let ref_ids = ref_ids(&built.refs);
            state.refs = built.refs;
            state.taken = taken;
            state.frame_refs.clear();
            state.previous_ref_targets = built.ref_targets;
            let scroll_delta_y = if !meta.url.is_empty() && state.previous_url == meta.url {
                meta.scroll_y - state.previous_scroll_y.unwrap_or(meta.scroll_y)
            } else {
                0.0
            };
            state.previous_scroll_y = Some(meta.scroll_y);
            state.previous_url = meta.url.clone();
            state.previous_mode = (opts.full, opts.unrolled);

            let result = SnapshotResult {
                scroll_delta_y,
                viewport_size: (meta.inner_width, meta.inner_height),
                errors: meta.errors,
                url: meta.url,
                title: meta.title,
                tree: built.tree,
                stats: built.stats,
                document: state.document,
            };
            (result, ref_ids, built.missed_frames)
        };

        // The page keeps the elements behind the refs and lets go of the rest, so a
        // later action reaches its element by ref.
        browser.evaluate(&keep_refs(&ref_ids, taken)).await?;

        // The frames of another origin, each read in its own document.
        if missed
            .iter()
            .any(|frame| cross_frames.contains(&frame.owner))
        {
            let mut found = FrameRefs {
                taken,
                ..FrameRefs::default()
            };
            let (tree, entered) = splice_frames(
                browser,
                Vec::new(),
                std::mem::take(&mut result.tree),
                missed,
                cross_frames,
                opts,
                &mut found,
            )
            .await;
            result.tree = tree;
            result.stats.refs += found.refs.len();
            result.stats.frames += found.entered;
            result.stats.frames_unreachable =
                result.stats.frames_unreachable - entered + found.unreachable;
            let mut state = self.state();
            for (shown, (entry, chain, inner)) in found.refs {
                state.refs.insert(shown.clone(), entry);
                state.frame_refs.insert(shown, (chain, inner));
            }
        }
        // Last: a call that was cut off before showed its caller nothing.
        self.state().read.insert(holder(), taken);
        Ok(result)
    }

    /// The document a ref lives in (the chain of `<iframe>` ids to it; none for the
    /// page) and the page-script target there, or the error for a ref no snapshot
    /// handed out, or not the last one this caller got.
    fn target(&self, r: &str) -> Result<(Vec<u64>, Value), String> {
        let state = self.state();
        let taken = state.taken;
        if state.is_of_another() {
            drop(state);
            Err(self.no_ref(r))
        } else if let Some((chain, inner)) = state.frame_refs.get(r) {
            Ok((chain.clone(), json!({ "ref": inner, "taken": taken })))
        } else if state.refs.contains_key(r) {
            Ok((Vec::new(), json!({ "ref": r, "taken": taken })))
        } else {
            drop(state);
            Err(self.no_ref(r))
        }
    }

    /// What `r` points at, for an action that is about to use it. A ref that keeps its number
    /// ([`SnapshotOptions::kept`], [`SnapshotOptions::steady`]) is judged once more, since the
    /// page may have put another row into its element, or drawn its row anew, since the last
    /// snapshot. The element and what is around it are read alone for that, and the page only
    /// when they are not what they were.
    /// shortcut: what a page does between this and the action is not noticed. Judge it in the
    /// call of the action if that moment ever matters.
    /// shortcut: where that place is most of the page this costs a second reading of it. Read
    /// only the words near the element then, if that ever shows.
    pub async fn ref_to_use(&self, browser: &dyn Browser, r: &str) -> Result<RefEntry, String> {
        self.refs_of_a_macro(browser).await?;
        let (stood, known, by_node, (full, unrolled)) = {
            let state = self.state();
            if state.is_of_another() {
                drop(state);
                return Err(self.no_ref(r));
            }
            let by_node = state.numbers.go_by_node();
            let known = state.refs.contains_key(r);
            // By its node alone only what the last outline shows is known.
            let stood = state.numbers.stood(r).filter(|_| known || !by_node);
            (stood, known, by_node, state.previous_mode)
        };
        if let Some(stood) = stood
            // One that is gone may say again what it did.
            && !(known && self.stands(browser, r, &stood).await)
        {
            if by_node {
                self.judge_node(browser, r, &stood, unrolled).await?;
                return self.ref_entry(r).ok_or_else(|| self.no_ref(r));
            }
            let opts = SnapshotOptions {
                full,
                unrolled,
                kept: true,
                ..SnapshotOptions::default()
            };
            self.capture_snapshot(browser, opts, Some(r)).await?;
            if self.ref_entry(r).is_none() {
                let refusal = self.moved(browser, r).await;
                let refusal = refusal.unwrap_or_else(|| self.no_ref(r));
                let moved = self.state().numbers.moved(r);
                self.ticks(browser, moved, unrolled).await;
                return Err(refusal);
            }
        }
        self.ref_entry(r).ok_or_else(|| self.no_ref(r))
    }

    /// A step of a saved macro names a ref by its number in an outline that starts at r1. When the
    /// refs at hand are somebody else's, or none, it gets that outline first.
    async fn refs_of_a_macro(&self, browser: &dyn Browser) -> Result<(), String> {
        let own = {
            let state = self.state();
            state.taken > 0 && state.read.get(&None) == Some(&state.taken)
        };
        if own || !in_saved_steps() {
            return Ok(());
        }
        let taken = self.take_snapshot(browser, SnapshotOptions::default());
        taken.await.map(drop)
    }

    /// The judgement of a ref that keeps its number whatever its element says. What the caller
    /// was shown stays the measure: it, or a rule of the app, decided by that.
    async fn judge_node(
        &self,
        browser: &dyn Browser,
        r: &str,
        stood: &Stood,
        unrolled: bool,
    ) -> Result<(), String> {
        let page = self.read_page(browser, unrolled).await?.unwrap_or_default();
        let still = self.state().numbers.still(stood, page.get(&stood.node));
        let Err(moved) = still else {
            return Ok(());
        };
        let clock = match self.ticks(browser, moved, unrolled).await {
            true => format!(" {TICKS}."),
            false => String::new(),
        };
        Err(format!(
            "ref \"{r}\" {OUTDATED}: its element left the page or has another name, or its row changed.{clock} Nothing was done. Call browser_snapshot and choose again by what it says."
        ))
    }

    /// What each node stands for now, which nobody is shown. `None` when the page is not the one
    /// of the last snapshot.
    async fn read_page(
        &self,
        browser: &dyn Browser,
        unrolled: bool,
    ) -> Result<Option<HashMap<u64, Meaning>>, String> {
        let raw = browser.evaluate(&capture_call()).await?;
        let page = read_capture(script_result(raw)?, unrolled);
        let same_page = page.meta.taken == Some(self.state().taken);
        Ok(same_page.then(|| stand_for(&page.trees, page.layout.as_ref())))
    }

    /// Whether numbers that `moved` do so by themselves: the page is read once more a moment later
    /// for that. A clock does not count from then on.
    async fn ticks(
        &self,
        browser: &dyn Browser,
        moved: Option<Box<Moved>>,
        unrolled: bool,
    ) -> bool {
        let Some(moved) = moved else {
            return false;
        };
        sleep(self.tick).await;
        let page = self.read_page(browser, unrolled).await.ok().flatten();
        page.is_some_and(|page| self.state().numbers.ticks(&moved, &page))
    }

    /// Whether the page still has the element of the ref `r` with the same name in the same
    /// row.
    async fn stands(&self, browser: &dyn Browser, r: &str, stood: &Stood) -> bool {
        let around = self.look(browser, r, stood.meaning.look).await;
        around.is_some_and(|around| around.still(stood))
    }

    /// The refusal of a ref that is gone because numbers in the row of its element moved. The
    /// holder is told what the row says now.
    async fn moved(&self, browser: &dyn Browser, r: &str) -> Option<String> {
        let (now, node, row, moved) = {
            let state = self.state();
            let (now, entry, how) = state.meant(r)?;
            let node = entry.backend_node_id;
            let Meant::Element(moved) = how else {
                return None;
            };
            if moved.is_empty() {
                return None;
            }
            (now.clone(), node, state.numbers.now(node)?.row, moved)
        };
        let row = self.look(browser, &now, row).await?;
        let row = row.says(node, &moved, MAX_UNITS);
        Some(self.state().gone(r, Some(&row)))
    }

    /// The place with the script's number `place` around the element of `r`, read alone.
    async fn look(&self, browser: &dyn Browser, r: &str, place: u64) -> Option<Part> {
        let (chain, target) = self.target(r).ok()?;
        let place = json!({ "row": place, "limits": limits() });
        let nodes = run_action(browser, &chain, target, "look", place).await;
        Part::new(nodes.and_then(script_result).ok()?)
    }

    /// What a caller is told about a ref the last snapshot does not have.
    pub fn no_ref(&self, r: &str) -> String {
        let state = self.state();
        if state.is_of_another() {
            format!(
                "ref \"{r}\" is from another tab or an older snapshot: another agent read this page last. Nothing was done. Give the tab of the ref, or call browser_snapshot and use a ref from it."
            )
        } else if state.document > 0 && state.numbers.gave(r) {
            state.gone(r, None)
        } else {
            format!("unknown ref \"{r}\" — call browser_snapshot first")
        }
    }

    /// Page-space centre of a ref, after scrolling it into view. Shared by every
    /// gesture so they inherit the frame-offset handling rather than re-deriving
    /// coordinates that would be wrong inside an iframe.
    pub async fn point_for_ref(&self, browser: &dyn Browser, r: &str) -> Result<RefPoint, String> {
        self.measure_ref(browser, r, Value::Null).await
    }

    /// The same place for a press before a text. An error when the element takes none, so
    /// that no box is ticked by it.
    pub async fn point_to_type_into(
        &self,
        browser: &dyn Browser,
        r: &str,
    ) -> Result<RefPoint, String> {
        self.measure_ref(browser, r, json!("text")).await
    }

    /// The box alone, for a mark or a stroke that starts elsewhere in it: what lies over the
    /// centre is no error.
    pub async fn marked_point_for_ref(
        &self,
        browser: &dyn Browser,
        r: &str,
    ) -> Result<RefPoint, String> {
        self.measure_ref(browser, r, Value::Bool(true)).await
    }

    /// Read the current box without scrolling the target or any parent frame.
    pub async fn display_point_for_ref(
        &self,
        browser: &dyn Browser,
        r: &str,
    ) -> Result<RefPoint, String> {
        self.measure_ref(browser, r, Value::Bool(false)).await
    }

    async fn measure_ref(
        &self,
        browser: &dyn Browser,
        r: &str,
        purpose: Value,
    ) -> Result<RefPoint, String> {
        let (chain, target) = self.target(r)?;
        let mut point: RefPoint =
            script_result(run_action(browser, &chain, target, "point", purpose.clone()).await?)?;
        // An other-origin frame's document measures from its own corner: add where
        // each frame on the way sits in the document around it.
        // shortcut: the frame is scrolled into view, not the element's place in it;
        // a target low in a frame taller than the window can still land off screen.
        for depth in 0..chain.len() {
            let frame = json!({ "frame": chain[depth] });
            let origin: RefPoint = script_result(
                run_action(
                    browser,
                    &chain[..depth],
                    frame,
                    "frameOrigin",
                    purpose.clone(),
                )
                .await?,
            )?;
            point.scrolled |= origin.scrolled;
            point.x += origin.x;
            point.y += origin.y;
            point.left += origin.x;
            point.top += origin.y;
        }
        Ok(point)
    }

    /// Run a small action on a ref inside the page and return what it produced.
    pub async fn act_on_ref(
        &self,
        browser: &dyn Browser,
        r: &str,
        action: RefAction,
    ) -> Result<Value, String> {
        let (chain, target) = self.target(r)?;
        let (name, value) = match action {
            RefAction::Focus => ("focus", Value::Null),
            RefAction::FocusToType => ("focus", Value::Bool(true)),
            RefAction::SetValue(text) => ("setValue", text.into()),
            RefAction::Text => ("text", Value::Null),
            RefAction::Select(values) => ("select", values.into()),
            RefAction::Press => ("press", Value::Null),
            RefAction::Click => ("click", Value::Null),
            RefAction::Hover => ("hover", Value::Null),
            RefAction::Field => ("field", Value::Null),
            RefAction::KeyDown => ("keydown", Value::Null),
            RefAction::Enter => ("enter", Value::Null),
            RefAction::Submit => ("submit", Value::Null),
            RefAction::Secret => ("secret", Value::Null),
        };
        run_action(browser, &chain, target, name, value).await
    }

    /// Which secret field a ref is.
    pub async fn ref_secret(
        &self,
        browser: &dyn Browser,
        r: &str,
    ) -> Result<Option<SecretField>, String> {
        SecretField::from_reply(&self.act_on_ref(browser, r, RefAction::Secret).await?)
    }

    /// What the page says about the field `r` before it gets an Enter key.
    pub async fn enter_field(&self, browser: &dyn Browser, r: &str) -> Result<EnterField, String> {
        script_result(self.act_on_ref(browser, r, RefAction::Field).await?)
    }

    /// [`insert_text_selector`] for a ref.
    pub async fn insert_text_ref(
        &self,
        browser: &dyn Browser,
        r: &str,
        insert: Insert<'_>,
    ) -> Result<Option<SecretField>, String> {
        let (chain, target) = self.target(r)?;
        let call = run_action(browser, &chain, target, "insertText", insert.arg());
        SecretField::from_reply(&selector::within_time(call).await?)
    }

    /// Give a ref keyboard focus without clicking it.
    ///
    /// Clicking to focus is not always equivalent: a click on a dialog's backdrop
    /// dismisses it, and a click on a listbox item selects the wrong row before the
    /// arrow keys ever run.
    pub async fn focus_ref(&self, browser: &dyn Browser, r: &str) -> Result<(), String> {
        self.act_on_ref(browser, r, RefAction::Focus).await?;
        Ok(())
    }

    /// Choose option(s) in a `<select>`.
    ///
    /// A native dropdown has no DOM to click: the option list is drawn by the OS,
    /// so the click and type paths cannot reach it. Setting `selected` and firing
    /// input/change is what Playwright does too, and it is the only way a form
    /// gated on a select can be completed — a real one blocked a card payment on
    /// its mandatory installment field, with no tool able to answer it.
    ///
    /// Returns the labels actually chosen.
    pub async fn select_ref(
        &self,
        browser: &dyn Browser,
        r: &str,
        values: &[String],
    ) -> Result<Vec<String>, String> {
        let picked = self
            .act_on_ref(browser, r, RefAction::Select(values.to_vec()))
            .await?;
        script_result(picked)
    }

    /// Scroll a specific container rather than the window, and return its new
    /// scroll position.
    ///
    /// `browser_scroll` moves the page, which does nothing for a list that scrolls
    /// inside its own box — the outline could show one and the agent had no way to
    /// advance it. Stepped rather than jumped, so lazy-loading handlers fire the way
    /// they would for a person.
    pub async fn scroll_ref_by(
        &self,
        browser: &dyn Browser,
        r: &str,
        delta_y: f64,
    ) -> Result<f64, String> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ScrollState {
            can_scroll: bool,
            scroll_top: f64,
        }
        self.refs_of_a_macro(browser).await?;
        let (chain, target) = self.target(r)?;
        let scroll_state = async || -> Result<ScrollState, String> {
            script_result(
                run_action(browser, &chain, target.clone(), "scrollState", Value::Null).await?,
            )
        };
        // A distance without an end would step forever.
        if !delta_y.is_finite() {
            return Err("scroll distance must be a finite number of pixels".to_owned());
        }
        if !scroll_state().await?.can_scroll {
            return Err("element does not scroll vertically".to_owned());
        }

        // Real wheel input over the element, not `scrollTop = n`.
        //
        // Assigning scrollTop moves the box but fires NO scroll event here: the
        // event is dispatched on a frame boundary, and an agent-driven window
        // produces none. Infinite scroll and lazy loading hang off that event, so
        // the container moved to its end and nothing ever appended — the position
        // was right and the page had not reacted at all.
        let point = self.point_for_ref(browser, r).await?;
        let sign = if delta_y >= 0.0 { 1.0 } else { -1.0 };
        let mut left = delta_y.abs();
        while left > 0.0 {
            let step = left.min(120.0);
            let wheel = Input::Wheel {
                x: point.x,
                y: point.y,
                dx: 0.0,
                dy: sign * step,
            };
            browser.input(wheel).await?;
            left -= step;
            sleep(WHEEL_STEP_PAUSE).await;
        }

        Ok(scroll_state().await?.scroll_top)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::task::Wake;

    use rever_tools_api::caller::as_external_agent;

    use super::*;

    /// Run a future to completion on this thread; a pending poll parks until woken.
    fn block_on<T>(future: impl Future<Output = T>) -> T {
        struct Unpark(std::thread::Thread);
        impl Wake for Unpark {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
        let mut future = std::pin::pin!(future);
        loop {
            match future.as_mut().poll(&mut Context::from_waker(&waker)) {
                Poll::Ready(value) => return value,
                Poll::Pending => std::thread::park(),
            }
        }
    }

    /// A browser that answers the page script from recorded payloads.
    #[derive(Default)]
    struct FakeBrowser {
        captures: Mutex<VecDeque<Value>>,
        actions: Mutex<VecDeque<Value>>,
        /// Every script call as `(command, argument)` source text.
        calls: Mutex<Vec<String>>,
        inputs: Mutex<Vec<Input>>,
        /// What the documents of other-origin frames answer, in the order asked.
        frame_captures: Mutex<VecDeque<Value>>,
        frame_actions: Mutex<VecDeque<Value>>,
        /// Every script call made inside a frame: the frame chain and the call.
        frame_calls: Mutex<Vec<(Vec<String>, String)>>,
        /// The number of the last snapshot, which the page reports with the next one.
        taken: Mutex<Value>,
        /// The elements of its refs.
        refs: Mutex<Value>,
        /// The page as it is once `captures` are read, also for a look at one row.
        now: Mutex<Option<Value>>,
    }

    impl FakeBrowser {
        fn with_captures(captures: impl IntoIterator<Item = Value>) -> Self {
            Self {
                captures: Mutex::new(captures.into_iter().collect()),
                ..Self::default()
            }
        }

        fn with_actions(self, actions: impl IntoIterator<Item = Value>) -> Self {
            *self.actions.lock().unwrap() = actions.into_iter().collect();
            self
        }

        /// The calls without the number of the snapshot, which every test counts up.
        fn calls(&self) -> Vec<String> {
            let calls = self.calls.lock().unwrap();
            let unnumbered = |call: &String| match call.split_once("\"taken\":") {
                Some((head, rest)) => {
                    let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
                    format!("{head}{}", rest.trim_start_matches(','))
                }
                None => call.clone(),
            };
            calls.iter().map(unnumbered).collect()
        }

        /// What the page script finds in the row of a ref: its nodes, with a root around them.
        fn look(&self, call: &str) -> Option<Value> {
            let page = self.now.lock().unwrap().clone()?;
            let argument = call.strip_prefix("(\"act\", ")?.strip_suffix(')')?;
            let argument: Value = serde_json::from_str(argument).unwrap();
            let node = self.refs.lock().unwrap()[argument["ref"].as_str()?].to_string();
            let row = argument["value"]["row"].to_string();
            let mut nodes = vec![json!({
                "nodeId": "root", "role": { "value": "RootWebArea" }, "childIds": [row]
            })];
            let mut at = 0;
            while at < nodes.len() {
                let inside = nodes[at]["childIds"].as_array().cloned();
                for id in inside.unwrap_or_default() {
                    let all = page["nodes"].as_array()?;
                    nodes.extend(all.iter().find(|node| node["nodeId"] == id).cloned());
                }
                at += 1;
            }
            Some(match nodes.iter().any(|at| at["nodeId"] == *node) {
                true => json!({ "ok": nodes }),
                false => json!({ "error": "the element is in another row" }),
            })
        }
    }

    impl Browser for FakeBrowser {
        fn evaluate<'a>(&'a self, expression: &'a str) -> BoxFuture<'a, Result<Value, String>> {
            Box::pin(async move {
                let call = expression
                    .strip_prefix(&format!("({PAGE_SCRIPT})"))
                    .ok_or("the expression is not a page script call")?;
                self.calls.lock().unwrap().push(call.to_owned());
                let recorded = if call.contains("\"action\":\"look\"") {
                    self.look(call)
                } else if call.starts_with("(\"capture\"") {
                    let mut page = self.captures.lock().unwrap().pop_front();
                    page = page.or_else(|| self.now.lock().unwrap().clone());
                    if let Some(meta) = page.as_mut().and_then(|page| page.get_mut("meta")) {
                        meta["taken"] = self.taken.lock().unwrap().clone();
                    }
                    page
                } else if call.starts_with("(\"setRefs\"") {
                    let call = call.strip_prefix("(\"setRefs\", ").unwrap();
                    let (refs, number) = call.trim_end_matches(')').rsplit_once(", ").unwrap();
                    *self.refs.lock().unwrap() = refs.parse().unwrap();
                    *self.taken.lock().unwrap() = number.parse().unwrap();
                    Some(json!(0))
                } else {
                    self.actions.lock().unwrap().pop_front()
                };
                recorded.ok_or_else(|| format!("no answer recorded for {call}"))
            })
        }

        fn input(&self, input: Input) -> BoxFuture<'_, Result<(), String>> {
            self.inputs.lock().unwrap().push(input);
            Box::pin(async { Ok(()) })
        }

        fn evaluate_in_frame<'a>(
            &'a self,
            frames: &'a [String],
            expression: &'a str,
        ) -> BoxFuture<'a, Result<Value, String>> {
            Box::pin(async move {
                let call = expression
                    .strip_prefix(&format!("({PAGE_SCRIPT})"))
                    .ok_or("the expression is not a page script call")?;
                self.frame_calls
                    .lock()
                    .unwrap()
                    .push((frames.to_vec(), call.to_owned()));
                let recorded = if call.starts_with("(\"capture\"") {
                    self.frame_captures.lock().unwrap().pop_front()
                } else if call.starts_with("(\"setRefs\"") {
                    Some(json!(0))
                } else {
                    self.frame_actions.lock().unwrap().pop_front()
                };
                recorded.ok_or_else(|| "the frame did not answer".to_owned())
            })
        }
    }

    fn snapshotter() -> Snapshotter {
        Snapshotter {
            settle_delay: Duration::ZERO,
            tick: Duration::ZERO,
            ..Snapshotter::default()
        }
    }

    fn snap(snapshotter: &Snapshotter, browser: &FakeBrowser, full: bool) -> SnapshotResult {
        let opts = SnapshotOptions {
            full,
            ..SnapshotOptions::default()
        };
        block_on(snapshotter.take_snapshot(browser, opts)).unwrap()
    }

    /// One capture of a single page.
    fn snap_once(page: &Page) -> SnapshotResult {
        let browser = FakeBrowser::with_captures([page.payload()]);
        snap(&snapshotter(), &browser, false)
    }

    /// What `r` points at after one capture of `page`.
    fn snap_entry(page: &Page, r: &str) -> RefEntry {
        let browser = FakeBrowser::with_captures([page.payload()]);
        let snapshotter = snapshotter();
        snap(&snapshotter, &browser, false);
        snapshotter.ref_entry(r).unwrap()
    }

    // Style strings of the recorded pages, by index.
    const STRINGS: [&str; 8] = [
        "visible",
        "hidden",
        "1",
        "0",
        "auto",
        "fixed",
        "rgb(20, 20, 20)",
        "clip",
    ];
    const S_HIDDEN: i64 = 1;
    const S_AUTO: i64 = 4;
    const S_FIXED: i64 = 5;
    const S_OPAQUE: i64 = 6;

    /// A recorded capture, built the way the page script reports one: node 1 is the
    /// document (RootWebArea), node 2 is `<html>` at path '' filling a 1000x3000 page,
    /// and the viewport is 1000x800 at the top.
    struct Page {
        url: String,
        /// Tree 0 is the page; the others are frames as (owner, url, nodes).
        trees: Vec<(u64, String, Vec<Value>)>,
        /// Which tree a node lives in.
        home: HashMap<u64, usize>,
        dom_ids: Vec<u64>,
        dom_parents: Vec<i64>,
        dom_index: HashMap<u64, usize>,
        rows: Vec<Row>,
        row_of: HashMap<u64, usize>,
        click_paths: Vec<&'static str>,
        click_skipped: bool,
        scroll_y: f64,
    }

    /// One layout row: the box of a node, its style strings and its scroll rects.
    struct Row {
        node_index: usize,
        bounds: [f64; 4],
        styles: [i64; 6],
        scroll_rect: Value,
        client_rect: Value,
    }

    impl Page {
        fn new() -> Self {
            let root = json!({
                "nodeId": "1", "backendDOMNodeId": 1,
                "role": { "value": "RootWebArea" }, "name": { "value": "Test page" },
                "childIds": []
            });
            let mut page = Page {
                url: "https://shop.test/".to_owned(),
                trees: vec![(0, String::new(), vec![root])],
                home: HashMap::from([(1, 0)]),
                dom_ids: vec![1],
                dom_parents: vec![-1],
                dom_index: HashMap::from([(1, 0)]),
                rows: Vec::new(),
                row_of: HashMap::new(),
                click_paths: Vec::new(),
                click_skipped: false,
                scroll_y: 0.0,
            };
            page.el(1, 2, "generic", "", [0.0, 0.0, 1000.0, 3000.0]);
            page
        }

        /// An element with a box and no accessibility node (aria-hidden, canvas internals).
        fn boxed(&mut self, parent: u64, id: u64, bounds: [f64; 4]) {
            self.dom_index.insert(id, self.dom_ids.len());
            self.dom_ids.push(id);
            self.dom_parents.push(self.dom_index[&parent] as i64);
            self.row_of.insert(id, self.rows.len());
            self.rows.push(Row {
                node_index: self.dom_index[&id],
                bounds,
                styles: [0, 2, -1, -1, -1, -1],
                scroll_rect: json!([]),
                client_rect: json!([]),
            });
        }

        /// An element: a box plus an accessibility node under `parent`'s.
        fn el(
            &mut self,
            parent: u64,
            id: u64,
            role: &str,
            name: &str,
            bounds: [f64; 4],
        ) -> &mut Value {
            self.boxed(parent, id, bounds);
            let mut node = json!({
                "nodeId": id.to_string(), "backendDOMNodeId": id,
                "role": { "value": role }, "childIds": []
            });
            if !name.is_empty() {
                node["name"] = json!({ "value": name });
            }
            self.attach(parent, id.to_string(), node)
        }

        fn text(&mut self, parent: u64, text: &str) {
            let id = format!("t{}", self.trees.iter().map(|t| t.2.len()).sum::<usize>());
            let node = json!({
                "nodeId": id, "role": { "value": "StaticText" }, "name": { "value": text }
            });
            self.attach(parent, id, node);
        }

        fn attach(&mut self, parent: u64, id: String, node: Value) -> &mut Value {
            let tree = self.home[&parent];
            if let Ok(id) = id.parse() {
                self.home.insert(id, tree);
            }
            let nodes = &mut self.trees[tree].2;
            let parent_id = parent.to_string();
            let parent_node = nodes.iter_mut().find(|n| n["nodeId"] == parent_id).unwrap();
            parent_node["childIds"]
                .as_array_mut()
                .unwrap()
                .push(json!(id));
            nodes.push(node);
            nodes.last_mut().unwrap()
        }

        /// The document of a same-origin frame, read through the `<iframe>` `owner`.
        fn frame(&mut self, owner: u64, root: u64, title: &str, url: &str) {
            let node = json!({
                "nodeId": root.to_string(), "backendDOMNodeId": root,
                "role": { "value": "RootWebArea" }, "name": { "value": title },
                "childIds": []
            });
            self.home.insert(root, self.trees.len());
            self.trees.push((owner, url.to_owned(), vec![node]));
            // The frame's elements hang under the <iframe> in the node table.
            self.dom_index.insert(root, self.dom_index[&owner]);
        }

        fn style(&mut self, id: u64, slot: usize, string: i64) {
            self.rows[self.row_of[&id]].styles[slot] = string;
        }

        /// Make `id` an overflow:auto box with this much content and room.
        fn scrolls(&mut self, id: u64, scroll_height: f64, client_height: f64) {
            self.style(id, 3, S_AUTO);
            let row = &mut self.rows[self.row_of[&id]];
            row.scroll_rect = json!([0, 0, 100, scroll_height]);
            row.client_rect = json!([0, 0, 100, client_height]);
        }

        fn payload(&self) -> Value {
            let column = |f: &dyn Fn(usize) -> Value| -> Vec<Value> {
                (0..self.rows.len()).map(f).collect()
            };
            let frames: Vec<Value> = self.trees[1..]
                .iter()
                .map(|(owner, url, nodes)| {
                    json!({
                        "frameId": format!("f{owner}"), "ownerBackendNodeId": owner,
                        "url": url, "nodes": nodes
                    })
                })
                .collect();
            json!({
                "meta": {
                    "url": self.url, "title": "Test page",
                    "scrollX": 0, "scrollY": self.scroll_y, "innerWidth": 1000, "innerHeight": 800
                },
                "nodes": self.trees[0].2,
                "frames": frames,
                "layout": {
                    "strings": STRINGS,
                    "documents": [{
                        "nodes": {
                            "backendNodeId": self.dom_ids,
                            "parentIndex": self.dom_parents,
                            "nodeType": self.dom_ids.iter().map(|&id| if id == 1 { 9 } else { 1 }).collect::<Vec<_>>()
                        },
                        "layout": {
                            "nodeIndex": column(&|row| json!(self.rows[row].node_index)),
                            "bounds": column(&|row| json!(self.rows[row].bounds)),
                            "styles": column(&|row| json!(self.rows[row].styles)),
                            "paintOrders": column(&|row| json!(row)),
                            "scrollRects": column(&|row| self.rows[row].scroll_rect.clone()),
                            "clientRects": column(&|row| self.rows[row].client_rect.clone())
                        }
                    }]
                },
                "click": { "paths": self.click_paths, "scanned": self.dom_ids.len(), "skipped": self.click_skipped }
            })
        }
    }

    fn lines(text: &[&str]) -> String {
        text.join("\n")
    }

    // --- outline ---

    #[test]
    fn writes_role_name_value_state_per_line_and_refs_actionable_nodes() {
        let mut page = Page::new();
        page.el(2, 3, "heading", "Shop", [0.0, 0.0, 500.0, 40.0])["properties"] =
            json!([{ "name": "level", "value": { "value": 1 } }]);
        page.text(3, "Shop");
        page.el(2, 4, "navigation", "Main", [0.0, 40.0, 1000.0, 40.0]);
        page.el(4, 5, "link", "Home", [0.0, 40.0, 100.0, 40.0]);
        page.text(5, "Home");
        page.el(2, 6, "button", "Buy now", [0.0, 100.0, 100.0, 40.0]);
        page.el(6, 7, "generic", "", [0.0, 100.0, 100.0, 40.0]);
        page.text(7, "Buy now");
        page.el(2, 8, "textbox", "Search", [0.0, 150.0, 200.0, 30.0])["value"] =
            json!({ "value": "shoes" });
        page.el(2, 9, "checkbox", "Accept", [0.0, 200.0, 20.0, 20.0])["properties"] =
            json!([{ "name": "checked", "value": { "value": "false" } }]);
        page.el(2, 10, "paragraph", "", [0.0, 240.0, 500.0, 40.0]);
        page.text(10, "  Free shipping over $50 ");
        page.el(2, 11, "button", "Pay", [0.0, 300.0, 100.0, 40.0])["properties"] = json!([
            { "name": "disabled", "value": { "value": true } },
            { "name": "expanded", "value": { "value": false } }
        ]);
        page.el(2, 12, "option", "Large", [0.0, 350.0, 100.0, 20.0])["properties"] =
            json!([{ "name": "selected", "value": { "value": true } }]);
        page.el(2, 13, "textbox", "Total", [0.0, 380.0, 100.0, 20.0])["properties"] =
            json!([{ "name": "readonly", "value": { "value": true } }]);

        let result = snap_once(&page);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - heading \"Shop\" level=1",
                "  - navigation \"Main\"",
                "    - link \"Home\" [ref=r1]",
                "  - button \"Buy now\" [ref=r2]",
                "  - textbox \"Search\" value=\"shoes\" [ref=r3]",
                "  - checkbox \"Accept\" checked=false [ref=r4]",
                "  - paragraph",
                "    - text \"Free shipping over $50\"",
                "  - button \"Pay\" disabled [ref=r5]",
                "  - option \"Large\" selected=true [ref=r6]",
                "  - textbox \"Total\" readonly [ref=r7]",
            ])
        );
        assert_eq!(result.url, "https://shop.test/");
        assert_eq!(result.title, "Test page");
        assert_eq!(
            result.stats,
            SnapshotStats {
                refs: 7,
                click_scanned: 0,
                ..SnapshotStats::default()
            }
        );
    }

    #[test]
    fn ignored_nodes_and_unnamed_generic_hoist_children_without_a_line() {
        let mut page = Page::new();
        page.el(2, 3, "button", "Ghost", [0.0, 0.0, 100.0, 40.0])["ignored"] = json!(true);
        page.el(3, 4, "button", "Inner", [0.0, 0.0, 50.0, 40.0]);
        page.el(2, 5, "generic", "Named group", [0.0, 50.0, 100.0, 40.0]);
        page.el(2, 6, "", "No role", [0.0, 100.0, 100.0, 40.0]);
        page.text(6, "plain");

        let result = snap_once(&page);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - button \"Inner\" [ref=r1]",
                "  - generic \"Named group\"",
                "  - text \"plain\"",
            ])
        );
    }

    #[test]
    fn drops_offscreen_and_hidden_nodes_and_summarizes_as_scroll_hints() {
        let mut page = Page::new();
        page.el(2, 3, "button", "Top", [0.0, 10.0, 100.0, 40.0]);
        page.el(2, 4, "button", "Below", [0.0, 1000.0, 100.0, 40.0]);
        page.el(2, 5, "button", "Far below", [0.0, 2500.0, 100.0, 40.0]);
        page.el(2, 6, "button", "Side", [1500.0, 100.0, 100.0, 40.0]);
        page.el(2, 7, "button", "Invisible", [0.0, 200.0, 100.0, 40.0]);
        page.style(7, 0, S_HIDDEN);
        // An off-screen container takes its subtree with it; the button is still counted.
        page.el(2, 8, "list", "", [0.0, 1200.0, 500.0, 300.0]);
        page.el(8, 9, "button", "Buried", [0.0, 1210.0, 100.0, 40.0]);

        let result = snap_once(&page);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - button \"Top\" [ref=r1]",
                "- [3 more actionable element(s) below the fold — nearest ~200px down]",
                "- [1 more actionable element(s) outside the horizontal viewport]",
            ])
        );
        assert_eq!(result.stats.refs, 1);
        assert_eq!(result.stats.hidden, 1);
        assert_eq!(result.stats.offscreen, 4);
    }

    #[test]
    fn unrolled_keeps_what_is_scrolled_to_and_nothing_hidden() {
        let mut page = Page::new();
        page.el(2, 3, "button", "Top", [0.0, 10.0, 100.0, 40.0]);
        page.el(2, 4, "button", "Far below", [0.0, 2500.0, 100.0, 40.0]);
        page.el(2, 5, "button", "Side", [1500.0, 100.0, 100.0, 40.0]);
        page.el(2, 6, "button", "Invisible", [0.0, 1200.0, 100.0, 40.0]);
        page.style(6, 0, S_HIDDEN);
        // A list that scrolls, and a part of the page that is folded up.
        page.el(2, 7, "list", "", [0.0, 100.0, 500.0, 200.0]);
        page.style(7, 3, S_AUTO);
        page.el(
            7,
            8,
            "button",
            "Further down the list",
            [0.0, 700.0, 100.0, 40.0],
        );
        page.el(2, 9, "group", "Folded", [0.0, 400.0, 500.0, 1.0]);
        page.style(9, 3, S_HIDDEN);
        page.el(9, 10, "button", "In the fold", [0.0, 420.0, 100.0, 40.0]);
        let browser = FakeBrowser::with_captures([page.payload()]);
        let opts = SnapshotOptions {
            unrolled: true,
            ..SnapshotOptions::default()
        };

        let tree = block_on(snapshotter().take_snapshot(&browser, opts))
            .unwrap()
            .tree;

        let shown = |name: &str| tree.contains(&format!("button \"{name}\" [ref="));
        assert!(
            shown("Top") && shown("Far below") && shown("Further down the list"),
            "{tree}"
        );
        assert!(
            !shown("Side") && !shown("Invisible") && !shown("In the fold"),
            "{tree}"
        );
    }

    #[test]
    fn full_writes_everything_without_filtering() {
        let mut page = Page::new();
        page.el(2, 3, "button", "Top", [0.0, 10.0, 100.0, 40.0]);
        page.el(2, 4, "button", "Below", [0.0, 1000.0, 100.0, 40.0]);
        page.el(2, 5, "button", "Invisible", [0.0, 200.0, 100.0, 40.0]);
        page.style(5, 0, S_HIDDEN);
        let browser = FakeBrowser::with_captures([page.payload()]);

        let result = snap(&snapshotter(), &browser, true);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - button \"Top\" [ref=r1]",
                "  - button \"Below\" [ref=r2]",
                "  - button \"Invisible\" [ref=r3]",
            ])
        );
        assert_eq!((result.stats.hidden, result.stats.offscreen), (0, 0));
    }

    #[test]
    fn size_0_wrapper_does_not_vanish_with_its_children() {
        let mut page = Page::new();
        page.el(2, 3, "navigation", "Menu", [0.0, 0.0, 1000.0, 0.0]);
        page.el(3, 4, "link", "Docs", [0.0, 0.0, 80.0, 30.0]);

        let result = snap_once(&page);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - navigation \"Menu\"",
                "    - link \"Docs\" [ref=r1]",
            ])
        );
    }

    #[test]
    fn control_covered_by_overlay_is_dropped_and_counted_hidden() {
        let mut page = Page::new();
        page.el(2, 3, "button", "Behind", [100.0, 100.0, 100.0, 40.0]);
        page.el(2, 4, "dialog", "Sign in", [0.0, 0.0, 1000.0, 800.0]);
        page.style(4, 4, S_FIXED);
        page.style(4, 5, S_OPAQUE);
        page.el(4, 5, "button", "Continue", [400.0, 400.0, 100.0, 40.0]);

        let result = snap_once(&page);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - dialog \"Sign in\"",
                "    - button \"Continue\" [ref=r1]",
            ])
        );
        assert_eq!(result.stats.hidden, 1);
        assert!(!result.stats.fell_back_to_full);
    }

    #[test]
    fn rebuilds_unfiltered_when_filter_drops_everything_unexplained() {
        // The container reads as hidden, so the walk never reaches the button, while
        // the button's own box is fine and the tally has nothing to report.
        let mut page = Page::new();
        page.el(2, 3, "main", "", [0.0, 0.0, 1000.0, 800.0]);
        page.style(3, 0, S_HIDDEN);
        page.el(
            3,
            4,
            "button",
            "Visible after all",
            [0.0, 10.0, 100.0, 40.0],
        );

        let result = snap_once(&page);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - main",
                "    - button \"Visible after all\" [ref=r1]",
            ])
        );
        assert!(result.stats.fell_back_to_full);
    }

    #[test]
    fn page_without_any_controls_is_not_reported_as_coordinate_mismatch() {
        let mut page = Page::new();
        page.el(2, 3, "heading", "Not found", [0.0, 0.0, 300.0, 40.0]);

        let result = snap_once(&page);

        assert_eq!(result.stats.refs, 0);
        assert!(!result.stats.fell_back_to_full);
    }

    #[test]
    fn does_not_filter_without_layout() {
        let mut page = Page::new();
        page.el(2, 3, "button", "Anywhere", [0.0, 5000.0, 100.0, 40.0]);
        let mut payload = page.payload();
        payload["layout"] = Value::Null;
        let browser = FakeBrowser::with_captures([payload]);

        let result = snap(&snapshotter(), &browser, false);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - button \"Anywhere\" [ref=r1]"
            ])
        );
        assert_eq!(result.stats.offscreen, 0);
    }

    // --- click scan ---

    #[test]
    fn roleless_click_target_gets_clickable_ref_named_by_inner_text() {
        let mut page = Page::new();
        page.el(2, 3, "generic", "", [0.0, 0.0, 300.0, 100.0]);
        page.el(3, 4, "generic", "", [0.0, 0.0, 300.0, 50.0]);
        page.text(4, "Card title");
        page.click_paths = vec!["0"];

        let result = snap_once(&page);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - clickable \"Card title\" [ref=r1] (click-scan)",
                "    - text \"Card title\"",
            ])
        );
        assert_eq!(result.stats.click_only_refs, 1);
        assert_eq!(result.stats.click_scanned, 1);
        assert_eq!(result.stats.click_matched, 1);
        let entry = snap_entry(&page, "r1");
        assert_eq!(
            (entry.role.as_str(), entry.name.as_str()),
            ("generic", "Card title")
        );
    }

    #[test]
    fn node_with_a_role_keeps_its_role_despite_click_signal() {
        let mut page = Page::new();
        page.el(2, 3, "button", "Save", [0.0, 0.0, 100.0, 40.0]);
        page.el(2, 4, "image", "Product photo", [0.0, 50.0, 100.0, 100.0]);
        page.click_paths = vec!["0", "1"];

        let result = snap_once(&page);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - button \"Save\" [ref=r1]",
                "  - image \"Product photo\" [ref=r2] (click-scan)",
            ])
        );
        assert_eq!(result.stats.click_only_refs, 1);
    }

    #[test]
    fn a_box_off_the_screen_is_a_bare_frame_around_the_visible_one_it_holds() {
        let mut page = Page::new();
        page.scroll_y = 4000.0;
        // A badge fixed to the window, in a link at the top of the page.
        page.el(2, 3, "link", "Cart 3", [0.0, 0.0, 100.0, 40.0]);
        page.text(3, "Cart");
        page.el(3, 4, "generic", "", [900.0, 4008.0, 40.0, 20.0]);
        page.text(4, "3");
        // A list item with a marker, and a box that only the click scan knows.
        page.el(2, 5, "listitem", "", [0.0, 100.0, 300.0, 40.0]);
        let marker = json!({
            "nodeId": "m1", "role": { "value": "ListMarker" }, "name": { "value": "1." }
        });
        page.attach(5, "m1".to_owned(), marker);
        page.el(5, 6, "generic", "", [0.0, 100.0, 300.0, 40.0]);
        page.text(6, "Help");
        page.el(6, 7, "button", "Chat", [900.0, 4700.0, 80.0, 40.0]);
        page.click_paths = vec!["1.0"];

        let result = snap_once(&page);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - link",
                "    - text \"3\"",
                "  - listitem",
                "    - button \"Chat\" [ref=r1]",
                "- [1 more actionable element(s) above the fold — nearest ~3960px up]",
            ])
        );
        // With `full` nothing is cut, and each has its name and its ref.
        let browser = FakeBrowser::with_captures([page.payload()]);
        let full = snap(&snapshotter(), &browser, true);
        assert!(
            full.tree.contains("- link \"Cart 3\" [ref=r1]"),
            "{}",
            full.tree
        );
        assert!(
            full.tree.contains("clickable \"Help\" [ref=r2]"),
            "{}",
            full.tree
        );
    }

    #[test]
    fn click_targets_missing_from_a11y_tree_are_written_at_the_end() {
        let mut page = Page::new();
        page.el(2, 3, "button", "Save", [0.0, 0.0, 100.0, 40.0]);
        page.boxed(2, 4, [0.0, 100.0, 400.0, 300.0]); // a canvas hidden from the tree
        page.boxed(2, 5, [0.0, 500.0, 4.0, 4.0]); // too small to be a target
        page.boxed(2, 6, [0.0, 2000.0, 400.0, 300.0]); // off-screen
        page.click_paths = vec!["1", "2", "3"];

        let result = snap_once(&page);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - button \"Save\" [ref=r1]",
                "- clickable [ref=r2] (click-scan, not in the a11y tree)",
            ])
        );
        assert_eq!(result.stats.refs, 2);
        assert_eq!(result.stats.click_only_refs, 1);
        assert_eq!(result.stats.click_matched, 3);
    }

    #[test]
    fn records_skipped_click_scan_in_stats() {
        let mut page = Page::new();
        page.el(2, 3, "button", "Save", [0.0, 0.0, 100.0, 40.0]);
        page.click_skipped = true;
        assert!(snap_once(&page).stats.click_scan_skipped);

        let mut payload = page.payload();
        payload["click"] = Value::Null;
        let browser = FakeBrowser::with_captures([payload]);
        assert!(
            snap(&snapshotter(), &browser, false)
                .stats
                .click_scan_skipped
        );
    }

    // --- scroll containers ---

    #[test]
    fn scroll_container_gets_ref_and_remaining_pixels_even_without_role() {
        let mut page = Page::new();
        page.el(2, 3, "generic", "", [0.0, 0.0, 300.0, 100.0]);
        page.scrolls(3, 400.0, 100.0);
        page.el(2, 4, "list", "Orders", [0.0, 100.0, 300.0, 100.0]);
        page.scrolls(4, 232.0, 100.0);
        page.el(2, 5, "", "", [0.0, 200.0, 300.0, 100.0]);
        page.scrolls(5, 150.0, 100.0);
        // Overflow below the noise threshold is not a scroller.
        page.el(2, 6, "generic", "", [0.0, 300.0, 300.0, 100.0]);
        page.scrolls(6, 110.0, 100.0);

        let result = snap_once(&page);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - generic [ref=r1] [scrollable +300px]",
                "  - list \"Orders\" [ref=r2] [scrollable +132px]",
                "  - scroller [ref=r3] [scrollable +50px]",
            ])
        );
        assert_eq!(snap_once(&page).stats.click_only_refs, 0);
    }

    // --- frames of another origin ---

    /// A page with a "Buy" button and a frame of another origin, and that frame's
    /// own document with a "Pay now" button.
    fn page_with_foreign_frame() -> (Value, Value) {
        let mut page = Page::new();
        page.el(2, 3, "Iframe", "Pay", [0.0, 0.0, 400.0, 300.0]);
        page.el(2, 4, "button", "Buy", [0.0, 320.0, 100.0, 40.0]);
        let mut top = page.payload();
        top["crossFrames"] = json!([{ "ownerBackendNodeId": 3 }]);
        let mut inside = Page::new();
        inside.el(2, 3, "button", "Pay now", [10.0, 10.0, 100.0, 40.0]);
        (top, inside.payload())
    }

    const PAY_FRAME: &str = "window.__reverSnapshot.crossFrames.get(3)";

    #[test]
    fn reads_cross_origin_frame_separately_and_attaches_under_iframe() {
        let (top, inside) = page_with_foreign_frame();
        let browser = FakeBrowser::with_captures([top]);
        browser.frame_captures.lock().unwrap().push_back(inside);
        let snapshotter = snapshotter();

        let result = snap(&snapshotter, &browser, false);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - Iframe \"Pay\"",
                "    - RootWebArea \"Test page\"",
                "      - button \"Pay now\" [ref=f1r1]",
                "  - button \"Buy\" [ref=r1]",
            ])
        );
        assert_eq!(result.stats.refs, 2);
        assert_eq!(result.stats.frames, 1);
        assert_eq!(result.stats.frames_unreachable, 0);
        assert_eq!(snapshotter.ref_entry("f1r1").unwrap().name, "Pay now");
        assert!(snapshotter.in_other_origin_frame("f1r1"));
        assert!(!snapshotter.in_other_origin_frame("r1"));
        // 프레임 안의 문서도 자기 ref를 기억한다.
        let calls = browser.frame_calls.lock().unwrap().clone();
        assert_eq!(calls[0].0, [PAY_FRAME]);
        assert!(calls[1].1.starts_with("(\"setRefs\", {\"r1\":"));
    }

    #[test]
    fn unread_cross_origin_frame_is_recorded_as_unreachable() {
        let (top, _) = page_with_foreign_frame();
        let browser = FakeBrowser::with_captures([top]);

        let result = snap(&snapshotter(), &browser, false);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - Iframe \"Pay\"",
                "  - button \"Buy\" [ref=r1]",
            ])
        );
        assert_eq!(result.stats.frames_unreachable, 1);
    }

    #[test]
    fn display_measurements_leave_the_target_and_parent_frame_in_place() {
        let (top, inside) = page_with_foreign_frame();
        let browser =
            FakeBrowser::with_captures([top]).with_actions([json!({ "ok": { "x": 20, "y": 30 } })]);
        browser.frame_captures.lock().unwrap().push_back(inside);
        browser
            .frame_actions
            .lock()
            .unwrap()
            .push_back(json!({ "ok": { "x": 3, "y": 4 } }));
        let snapshotter = snapshotter();
        snap(&snapshotter, &browser, false);
        let point = block_on(snapshotter.display_point_for_ref(&browser, "f1r1")).unwrap();
        assert_eq!((point.x, point.y), (23.0, 34.0));
        assert!(
            browser
                .calls()
                .last()
                .unwrap()
                .contains(r#""action":"frameOrigin","value":false"#)
        );
        assert!(
            browser
                .frame_calls
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .1
                .contains(r#""action":"point","value":false"#)
        );
    }

    #[test]
    fn frame_ref_runs_in_its_frame_and_adds_frame_position_to_coords() {
        let (top, inside) = page_with_foreign_frame();
        let browser = FakeBrowser::with_captures([top])
            .with_actions([json!({ "ok": { "x": 200.0, "y": 300.0 } })]);
        browser.frame_captures.lock().unwrap().push_back(inside);
        browser.frame_actions.lock().unwrap().push_back(json!({
            "ok": { "x": 60.0, "y": 30.0, "left": 10.0, "top": 10.0, "width": 100.0, "height": 40.0 }
        }));
        let snapshotter = snapshotter();
        snap(&snapshotter, &browser, false);

        let point = block_on(snapshotter.point_for_ref(&browser, "f1r1")).unwrap();

        assert_eq!((point.x, point.y), (260.0, 330.0));
        assert_eq!((point.left, point.top), (210.0, 310.0));
        assert_eq!((point.width, point.height), (100.0, 40.0));
        // 누르는 곳은 프레임 안에서 재고, 프레임의 자리는 바깥 문서에서 잰다.
        let inside_call = browser.frame_calls.lock().unwrap().last().unwrap().clone();
        assert_eq!(inside_call.0, [PAY_FRAME]);
        assert!(
            inside_call.1.contains("\"ref\":\"r1\""),
            "{}",
            inside_call.1
        );
        let outside_call = browser.calls().last().unwrap().clone();
        assert!(outside_call.contains("\"frameOrigin\""), "{outside_call}");
        assert!(outside_call.contains("\"frame\":3"), "{outside_call}");
    }

    // --- frames ---

    #[test]
    fn attaches_same_origin_frame_under_iframe_and_counts_unreachable() {
        let mut page = Page::new();
        page.el(2, 3, "Iframe", "Pay", [0.0, 0.0, 400.0, 300.0]);
        page.frame(3, 20, "Pay doc", "https://shop.test/pay");
        page.el(20, 21, "generic", "", [0.0, 0.0, 400.0, 300.0]);
        page.el(21, 22, "generic", "", [0.0, 0.0, 400.0, 300.0]);
        page.el(22, 23, "button", "Pay now", [10.0, 10.0, 100.0, 40.0]);
        // Cross-origin: the script could not read it, so no frame was reported.
        page.el(2, 4, "Iframe", "Ads", [0.0, 300.0, 400.0, 100.0]);
        // aria-hidden <iframe>: a frame with no node to hang under.
        page.boxed(2, 5, [0.0, 400.0, 400.0, 100.0]);
        page.frame(5, 30, "Tracker", "https://shop.test/pixel");
        page.el(30, 31, "generic", "", [0.0, 400.0, 400.0, 100.0]);
        page.el(31, 32, "generic", "", [0.0, 400.0, 400.0, 100.0]);
        page.el(32, 33, "button", "Allow", [10.0, 410.0, 100.0, 40.0]);

        let result = snap_once(&page);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - Iframe \"Pay\"",
                "    - RootWebArea \"Pay doc\"",
                "      - button \"Pay now\" [ref=r1]",
                "  - Iframe \"Ads\"",
                "- Iframe (hidden from the a11y tree) \"https://shop.test/pixel\"",
                "  - RootWebArea \"Tracker\"",
                "    - button \"Allow\" [ref=r2]",
            ])
        );
        assert_eq!(result.stats.frames, 2);
        assert_eq!(result.stats.frames_unreachable, 1);
        assert_eq!(result.stats.frames_empty, 0);
    }

    #[test]
    fn unread_lineless_frame_is_listed_at_end_and_counted_unreachable() {
        let mut page = Page::new();
        page.el(2, 3, "button", "Save", [0.0, 0.0, 100.0, 40.0]);
        let mut payload = page.payload();
        payload["unlistedFrames"] = json!([
            { "frameId": "f8", "url": "https://ads.test/beacon" },
            { "frameId": "f9", "url": "" }
        ]);
        let browser = FakeBrowser::with_captures([payload]);

        let result = snap(&snapshotter(), &browser, false);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - button \"Save\" [ref=r1]",
                "- Iframe (hidden from the a11y tree) \"https://ads.test/beacon\"",
                "- Iframe (hidden from the a11y tree) \"f9\"",
            ])
        );
        assert_eq!(result.stats.frames, 0);
        assert_eq!(result.stats.frames_unreachable, 2);
    }

    #[test]
    fn root_only_frame_counts_as_empty_and_is_named_by_id_without_url() {
        let mut page = Page::new();
        page.boxed(2, 5, [0.0, 0.0, 400.0, 100.0]);
        page.frame(5, 30, "", "");

        let result = snap_once(&page);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "- Iframe (hidden from the a11y tree) \"f5\"",
                "  - RootWebArea",
            ])
        );
        assert_eq!(result.stats.frames, 1);
        assert_eq!(result.stats.frames_empty, 1);
    }

    // --- *new ---

    fn buttons(names: &[(u64, &str)]) -> Page {
        let mut page = Page::new();
        for (row, &(id, name)) in names.iter().enumerate() {
            page.el(2, id, "button", name, [0.0, 50.0 * row as f64, 100.0, 40.0]);
        }
        page
    }

    #[test]
    fn next_snapshot_of_same_document_marks_newly_appeared_refs_new() {
        let before = buttons(&[(10, "Add"), (11, "Remove")]);
        let after = buttons(&[(10, "Add"), (12, "Undo"), (11, "Remove")]);
        let browser = FakeBrowser::with_captures([before.payload(), after.payload()]);
        let snapshotter = snapshotter();

        let first = snap(&snapshotter, &browser, false);
        let second = snap(&snapshotter, &browser, false);

        assert_eq!(first.stats.new_refs, 0);
        assert!(!first.tree.contains("*new"));
        assert_eq!(
            second.tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - button \"Add\" [ref=r1]",
                "  - button \"Undo\" *new [ref=r2]",
                "  - button \"Remove\" [ref=r3]",
            ])
        );
        assert_eq!(second.stats.new_refs, 1);
    }

    #[test]
    fn a_steady_outline_leaves_every_element_its_ref() {
        let before = buttons(&[(10, "Add"), (11, "Remove")]);
        let after = buttons(&[(12, "Undo"), (10, "Add"), (11, "Remove")]);
        let browser = FakeBrowser::with_captures([before.payload(), after.payload()]);
        let snapshotter = snapshotter();
        let trees = [(), ()].map(|()| steady(&snapshotter, &browser).tree);
        assert_eq!(
            trees[1],
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - button \"Undo\" *new [ref=r3]",
                "  - button \"Add\" [ref=r1]",
                "  - button \"Remove\" [ref=r2]",
            ])
        );
        assert!(trees[0].contains("\"Remove\" [ref=r2]"));
    }

    fn steady(snapshotter: &Snapshotter, browser: &FakeBrowser) -> SnapshotResult {
        let opts = SnapshotOptions {
            steady: true,
            ..SnapshotOptions::default()
        };
        block_on(snapshotter.take_snapshot(browser, opts)).unwrap()
    }

    /// A tab of a scan with an outline of `page`.
    fn steady_tab(page: &Page) -> (Snapshotter, FakeBrowser) {
        let (browser, snapshotter) = (FakeBrowser::with_captures([page.payload()]), snapshotter());
        steady(&snapshotter, &browser);
        (snapshotter, browser)
    }

    /// The element of the steady ref `r`, once the page is as `now` and nobody took a snapshot
    /// of that.
    fn steady_use(
        (snapshotter, browser): &(Snapshotter, FakeBrowser),
        now: &Page,
        r: &str,
    ) -> Result<u64, String> {
        *browser.now.lock().unwrap() = Some(now.payload());
        let entry = block_on(snapshotter.ref_to_use(browser, r))?;
        Ok(entry.backend_node_id)
    }

    /// What `use_it` gives when the page is as the first one of `pages` once it is read, and as
    /// the second one a moment later.
    fn as_it_goes_on<T>(browser: &FakeBrowser, pages: [&Page; 2], use_it: impl FnOnce() -> T) -> T {
        let pages = pages.map(Page::payload);
        browser.captures.lock().unwrap().extend(pages);
        let used = use_it();
        browser.captures.lock().unwrap().clear();
        used
    }

    #[test]
    fn a_steady_ref_is_refused_until_the_next_outline_shows_its_other_row() {
        let list = orders(&[(20, "Ann"), (30, "Bob")]);
        let tab = steady_tab(&list);
        assert_eq!(steady_use(&tab, &list, "r1"), Ok(21));
        // Each element has the text of the other row.
        let filled = orders(&[(20, "Bob"), (30, "Ann")]);
        for _ in 0..2 {
            let error = steady_use(&tab, &filled, "r1").unwrap_err();
            assert!(error.contains(OUTDATED), "{error}");
            assert!(error.contains("Nothing was done"), "{error}");
        }
        // Its row is back.
        assert_eq!(steady_use(&tab, &list, "r1"), Ok(21));
        *tab.1.now.lock().unwrap() = Some(filled.payload());
        let tree = steady(&tab.0, &tab.1).tree;
        assert_eq!(refs_with(&tree, "Delete"), ["r1", "r2"]);
        assert_eq!(steady_use(&tab, &filled, "r1"), Ok(21));
    }

    #[test]
    fn a_steady_ref_whose_row_stayed_costs_one_look() {
        let list = orders(&[(20, "Ann"), (30, "Bob")]);
        let tab = steady_tab(&list);
        let before = tab.1.calls().len();
        assert!(steady_use(&tab, &list, "r2").is_ok());
        let calls = tab.1.calls().split_off(before);
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert!(calls[0].contains("\"action\":\"look\""), "{calls:?}");
    }

    #[test]
    fn a_steady_ref_is_refused_when_its_element_left_or_got_another_name() {
        let tab = steady_tab(&buttons(&[(10, "Add"), (11, "Follow"), (12, "Undo")]));
        let now = buttons(&[(10, "Add"), (11, "Unfollow")]);
        assert_eq!(steady_use(&tab, &now, "r1"), Ok(10));
        for r in ["r2", "r3"] {
            let error = steady_use(&tab, &now, r).unwrap_err();
            assert!(error.contains(OUTDATED), "{r}: {error}");
        }
        let error = steady_use(&tab, &now, "r9").unwrap_err();
        assert!(error.starts_with("unknown ref"), "{error}");
    }

    /// A row with a clock, which another one follows.
    #[test]
    fn a_clock_refuses_a_steady_ref_once() {
        let offers = |second: u64, names: [&str; 2]| {
            let row = |name: &str| format!("{name} ends in 02:13:{second}");
            let [one, two] = names.map(row);
            orders(&[(20, &one), (30, &two)])
        };
        let names = ["Shoe", "Hat"];
        let tab = steady_tab(&offers(45, names));
        let first = offers(44, names);
        let refused = as_it_goes_on(&tab.1, [&first, &offers(43, names)], || {
            steady_use(&tab, &first, "r1")
        });
        let refused = refused.unwrap_err();
        assert!(refused.contains(TICKS), "{refused}");
        // Also before the next outline.
        assert_eq!(steady_use(&tab, &offers(42, names), "r1"), Ok(21));
        steady(&tab.0, &tab.1);
        assert_eq!(steady_use(&tab, &offers(41, names), "r1"), Ok(21));
        // The other words of the row still count.
        assert!(steady_use(&tab, &offers(40, ["Hat", "Shoe"]), "r1").is_err());
    }

    /// Rows that say the same but for their numbers, whose elements the page fills by their place.
    fn numbered(numbers: &[u64]) -> Page {
        let names = numbers.iter().map(|number| format!("Order {number}"));
        let names: Vec<_> = names.collect();
        let ids = (20..).step_by(10);
        orders(
            &ids.zip(names.iter().map(String::as_str))
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn the_number_of_the_next_record_counts_as_the_one_before_did() {
        // One stays for a second, and in the last list another one is there by then.
        let lists: [[&[u64]; 2]; 2] = [
            [&[1043, 1044], &[1043, 1044]],
            [&[1042, 1043, 1044], &[1043, 1044, 1045]],
        ];
        for [first, then] in lists {
            let before: Vec<u64> = (1041..).take(first.len()).collect();
            let last: Vec<u64> = then.iter().map(|number| number + 9).collect();
            let (first, then) = (&numbered(first), &numbered(then));

            let tab = steady_tab(&numbered(&before));
            let refused = as_it_goes_on(&tab.1, [first, then], || steady_use(&tab, first, "r1"));
            let refused = refused.unwrap_err();
            assert!(!refused.contains(TICKS), "{refused}");
            *tab.1.now.lock().unwrap() = Some(then.payload());
            steady(&tab.0, &tab.1);
            assert_eq!(steady_use(&tab, then, "r1"), Ok(21));
            let error = steady_use(&tab, &numbered(&last), "r1").unwrap_err();
            assert!(error.contains(OUTDATED), "{error}");

            let browser = FakeBrowser::with_captures([numbered(&before).payload()]);
            let snapshotter = snapshotter();
            kept_by("one", &snapshotter, &browser);
            let refused = as_it_goes_on(&browser, [first, then], || {
                used(&snapshotter, &browser, first, "r1").map(drop)
            });
            assert!(refused.is_err());
            *browser.now.lock().unwrap() = Some(then.payload());
            let tree = kept_by("one", &snapshotter, &browser).tree;
            let r = &refs_with(&tree, "Delete")[0];
            assert!(used(&snapshotter, &browser, then, r).is_ok(), "{r}");
            assert!(used(&snapshotter, &browser, &numbered(&last), r).is_err());
        }
    }

    #[test]
    fn the_number_of_a_record_counts_beside_a_clock_in_the_same_text() {
        let order = |number: u64, second: u64| {
            let text = format!("Order {number}, reserved for 09:{second}");
            orders(&[(20, &text), (30, "Order 7, paid")])
        };
        let tab = steady_tab(&order(1041, 45));
        let first = order(1041, 44);
        let refused = as_it_goes_on(&tab.1, [&first, &order(1041, 43)], || {
            steady_use(&tab, &first, "r1")
        });
        assert!(refused.unwrap_err().contains(TICKS));
        assert_eq!(steady_use(&tab, &order(1041, 42), "r1"), Ok(21));
        assert!(steady_use(&tab, &order(1042, 41), "r1").is_err());
    }

    /// A queue that fills its rows by their place, with a time beside each record that runs.
    #[test]
    fn the_number_of_a_record_counts_while_the_time_beside_it_runs() {
        let ticket: fn(u64) -> String = |nth| format!("Ticket {} waiting", 1041 + nth);
        let slot: fn(u64) -> String = |nth| format!("Slot {}:00 held for", 9 + nth);
        // The records came some seconds one after the other. With one second between them the
        // next one shows the same time in the next second.
        for (record, gap, kept) in [
            (ticket, 19, false),
            (ticket, 19, true),
            (ticket, 1, false),
            (ticket, 1, true),
            (slot, 19, false),
            (slot, 19, true),
        ] {
            let queue = |taken: u64, second: u64| {
                let row = |nth: u64| {
                    let time = 192 + second - gap * nth;
                    format!("{} 0{}:{:02}", record(nth), time / 60, time % 60)
                };
                let [one, two] = [taken, taken + 1].map(row);
                orders(&[(20, &one), (30, &two)])
            };
            let tab = (snapshotter(), FakeBrowser::default());
            // The ref of the first row in an outline of `page`.
            let outline = |page: &Page| {
                *tab.1.now.lock().unwrap() = Some(page.payload());
                let tree = match kept {
                    true => kept_by("one", &tab.0, &tab.1).tree,
                    false => steady(&tab.0, &tab.1).tree,
                };
                refs_with(&tree, "Delete").remove(0)
            };
            let press = |r: &str, pages: [&Page; 2]| {
                as_it_goes_on(&tab.1, pages, || match kept {
                    true => used(&tab.0, &tab.1, pages[0], r).map(|entry| entry.backend_node_id),
                    false => steady_use(&tab, pages[0], r),
                })
            };
            // One is taken before the press and the next one a second later.
            let two_are_taken = |taken: u64, second: u64| {
                let r = outline(&queue(taken, second));
                let [first, then] = [1, 2].map(|more| queue(taken + more, second + 19 + more));
                assert!(press(&r, [&first, &then]).is_err());
                let r = outline(&then);
                assert_eq!(press(&r, [&then, &then]), Ok(21));
                let next = queue(taken + 3, second + 22);
                let pressed = press(&r, [&next, &next]);
                assert!(pressed.is_err(), "{} {gap} {kept}", record(taken + 3));
            };
            two_are_taken(0, 0);

            // The record stays while its time runs.
            let r = outline(&queue(3, 30));
            assert!(press(&r, [&queue(3, 31), &queue(3, 32)]).is_err());
            let r = outline(&queue(3, 33));
            let now = queue(3, 34);
            assert_eq!(
                press(&r, [&now, &now]),
                Ok(21),
                "{} {gap} {kept}",
                record(3)
            );

            // Now that its time is known for a clock.
            two_are_taken(3, 35);
        }
    }

    #[test]
    fn a_control_with_a_clock_in_its_name_is_refused_once() {
        // A button, and a card that is one link, each beside another one of its kind.
        for (role, row, names) in [
            ("button", "generic", ["Checkout, reserved"; 2]),
            ("button", "listitem", ["Checkout, reserved", "Leave in"]),
            ("link", "listitem", ["Shoe ends in", "Hat ends in"]),
        ] {
            let page = |titles: [&str; 2], second: u64| {
                let mut page = Page::new();
                for (at, name) in names.into_iter().enumerate() {
                    let (id, y) = (20 + 10 * at as u64, 100.0 * at as f64);
                    page.el(2, id, row, "", [0.0, y, 900.0, 40.0]);
                    page.text(id, titles[at]);
                    let name = format!("{name} 0{}:{second}", 9 - at);
                    page.el(id, id + 1, role, &name, [100.0, y, 90.0, 40.0]);
                }
                page
            };
            let at = |second| page(["Ann", "Bob"], second);
            let tab = steady_tab(&at(45));
            let refused = as_it_goes_on(&tab.1, [&at(44), &at(43)], || {
                steady_use(&tab, &at(44), "r1")
            });
            let refused = refused.unwrap_err();
            assert!(refused.contains(TICKS), "{refused}");
            assert_eq!(steady_use(&tab, &at(42), "r1"), Ok(21), "{role}");

            let browser = FakeBrowser::with_captures([at(45).payload()]);
            let snapshotter = snapshotter();
            kept_by("one", &snapshotter, &browser);
            let refused = as_it_goes_on(&browser, [&at(44), &at(43)], || {
                used(&snapshotter, &browser, &at(44), "r1").map(drop)
            });
            assert!(refused.is_err());
            *browser.now.lock().unwrap() = Some(at(42).payload());
            let shown = |tree: &str| refs_with(tree, &format!("{} 09:", names[0])).remove(0);
            let r = shown(&kept_by("one", &snapshotter, &browser).tree);
            let entry = used(&snapshotter, &browser, &at(41), &r);
            assert_eq!(entry.unwrap().backend_node_id, 21, "{role}");
            // The next outline has it by the same ref.
            *browser.now.lock().unwrap() = Some(at(40).payload());
            assert_eq!(shown(&kept_by("one", &snapshotter, &browser).tree), r);

            // The row still counts, also of one that its name told from the others before.
            let swapped = page(["Bob", "Ann"], 41);
            assert!(steady_use(&tab, &swapped, "r1").is_err(), "{role} {row}");
            let refused = used(&snapshotter, &browser, &swapped, &r).is_err();
            assert!(refused, "{role} {row}");
        }
    }

    #[test]
    fn a_name_with_the_number_of_another_record_is_refused_each_time() {
        let page = |number: u64| buttons(&[(10, &format!("Delete order {number}")), (11, "Undo")]);
        let tab = steady_tab(&page(1041));
        for (at, now) in [(1041, 1043), (1043, 1044)] {
            *tab.1.now.lock().unwrap() = Some(page(at).payload());
            steady(&tab.0, &tab.1);
            assert_eq!(steady_use(&tab, &page(at), "r1"), Ok(10));
            let error = steady_use(&tab, &page(now), "r1").unwrap_err();
            assert!(
                error.contains(OUTDATED) && !error.contains(TICKS),
                "{error}"
            );
        }

        let browser = FakeBrowser::with_captures([page(1041).payload()]);
        let snapshotter = snapshotter();
        kept_by("one", &snapshotter, &browser);
        for (r, now) in [("r1", 1043), ("r3", 1044)] {
            assert!(used(&snapshotter, &browser, &page(now), r).is_err(), "{r}");
        }
        let entry = used(&snapshotter, &browser, &page(1044), "r4");
        assert_eq!(entry.unwrap().backend_node_id, 10);
    }

    /// The next outline for the agent `who`, which keeps the ones it got.
    fn kept_by(who: &str, snapshotter: &Snapshotter, browser: &FakeBrowser) -> SnapshotResult {
        let opts = SnapshotOptions {
            kept: true,
            ..SnapshotOptions::default()
        };
        let agent = AgentId::from_wire(Some(who));
        let taken = as_external_agent(agent, snapshotter.take_snapshot(browser, opts));
        block_on(taken).unwrap()
    }

    /// The refs of the lines with `text`, in their order.
    fn refs_with(tree: &str, text: &str) -> Vec<String> {
        let lines = tree.lines().filter(|line| line.contains(text));
        lines
            .map(|line| {
                let (_, r) = line.rsplit_once("[ref=").unwrap();
                r.split(']').next().unwrap().to_owned()
            })
            .collect()
    }

    /// The refs with `text` in two pages that one agent sees one after the other, and what
    /// it is told when it uses each old one after that.
    fn refs_then(before: &Page, after: &Page, text: &str) -> (Vec<String>, Vec<String>, Vec<bool>) {
        let browser = FakeBrowser::with_captures([before.payload(), after.payload()]);
        let snapshotter = snapshotter();
        let trees = [(), ()].map(|()| kept_by("one", &snapshotter, &browser).tree);
        let [old, new] = trees.map(|tree| refs_with(&tree, text));
        let refused = old
            .iter()
            .map(|r| {
                browser
                    .actions
                    .lock()
                    .unwrap()
                    .push_back(json!({ "ok": true }));
                match block_on(snapshotter.act_on_ref(&browser, r, RefAction::Click)) {
                    Ok(_) => false,
                    Err(error) => {
                        assert!(error.contains("Nothing was done"), "{error}");
                        true
                    }
                }
            })
            .collect();
        (old, new, refused)
    }

    /// Rows of a list that are boxes without a role, each with a name and a "Delete": the
    /// element of the row, its name. The button of the row 20 is the element 21.
    fn orders(rows: &[(u64, &str)]) -> Page {
        let mut page = Page::new();
        page.el(2, 9, "heading", "Orders", [0.0, 0.0, 900.0, 40.0]);
        page.el(2, 10, "generic", "", [0.0, 50.0, 900.0, 700.0]);
        for (at, &(id, name)) in rows.iter().enumerate() {
            let y = 50.0 + 50.0 * at as f64;
            page.el(10, id, "generic", "", [0.0, y, 900.0, 50.0]);
            page.text(id, name);
            page.el(id, id + 1, "button", "Delete", [700.0, y, 100.0, 40.0]);
        }
        page
    }

    #[test]
    fn a_sorted_list_never_leaves_a_ref_in_another_row() {
        let list = orders(&[(20, "Ann"), (30, "Bob")]);
        // The elements move with their rows.
        let moved = orders(&[(30, "Bob"), (20, "Ann")]);
        let (old, new, refused) = refs_then(&list, &moved, "Delete");
        assert_eq!(
            (new, refused),
            (vec![old[1].clone(), old[0].clone()], vec![false; 2])
        );
        // The elements stay and get the texts of the other rows.
        let filled = orders(&[(20, "Bob"), (30, "Ann")]);
        let (old, new, refused) = refs_then(&list, &filled, "Delete");
        assert!(new.iter().all(|r| !old.contains(r)), "{old:?} {new:?}");
        assert_eq!(refused, [true; 2]);
    }

    #[test]
    fn a_deleted_row_takes_its_ref_along_and_leaves_none_in_the_row_that_moved_up() {
        let list = orders(&[(20, "Ann"), (30, "Bob"), (40, "Cid")]);
        let (old, new, refused) = refs_then(&list, &orders(&[(30, "Bob"), (40, "Cid")]), "Delete");
        assert_eq!((&new[..], refused), (&old[1..], vec![true, false, false]));
        let (old, new, refused) = refs_then(&list, &orders(&[(20, "Bob"), (30, "Cid")]), "Delete");
        assert!(new.iter().all(|r| !old.contains(r)), "{old:?} {new:?}");
        assert_eq!(refused, [true; 3]);
        // The last row has no other one to be told from.
        let (_, _, refused) = refs_then(&list, &orders(&[(20, "Cid")]), "Delete");
        assert_eq!(refused, [true; 3]);
    }

    #[test]
    fn a_single_row_that_shows_another_order_gives_its_button_a_new_ref() {
        let row = |name: &str| {
            let mut page = Page::new();
            page.el(2, 20, "listitem", "", [0.0, 0.0, 900.0, 50.0]);
            page.text(20, name);
            page.el(20, 21, "button", "Delete", [700.0, 0.0, 100.0, 40.0]);
            page
        };
        let (_, _, refused) = refs_then(&row("Ann"), &row("Bob"), "Delete");
        assert_eq!(refused, [true]);
        let (old, new, refused) = refs_then(&row("Ann"), &row("Ann"), "Delete");
        assert_eq!((old, refused), (new, vec![false]));
    }

    #[test]
    fn a_button_with_another_text_gets_another_ref() {
        let before = buttons(&[(10, "Add"), (11, "Follow")]);
        let after = buttons(&[(10, "Add"), (11, "Unfollow")]);
        let (old, new, refused) = refs_then(&before, &after, "button");
        assert_eq!(refused, [false, true]);
        assert_eq!(old[0], new[0]);
        assert_ne!(old[1], new[1]);
    }

    #[test]
    fn a_new_element_takes_the_ref_of_the_one_whose_place_and_row_it_has() {
        let before = orders(&[(20, "Ann"), (30, "Bob")]);
        let (old, new, refused) =
            refs_then(&before, &orders(&[(60, "Ann"), (70, "Bob")]), "Delete");
        assert_eq!((old, refused), (new, vec![false; 2]));
        // Another row in the place of the first one, and the rows in another order.
        let (_, _, refused) = refs_then(&before, &orders(&[(60, "Cid"), (70, "Bob")]), "Delete");
        assert_eq!(refused, [true, false]);
        let (old, new, _) = refs_then(&before, &orders(&[(60, "Bob"), (70, "Ann")]), "Delete");
        assert!(new.iter().all(|r| !old.contains(r)), "{old:?} {new:?}");
        // The only button of its name goes by the words before it.
        let one = |id: u64, name: &str| orders(&[(id, name)]);
        let (_, _, refused) =
            refs_then(&one(20, "Ann, 3 items"), &one(60, "Ann, 4 items"), "Delete");
        assert_eq!(refused, [false]);
        let (_, _, refused) = refs_then(&one(20, "Ann"), &one(60, "Bob"), "Delete");
        assert_eq!(refused, [true]);
    }

    /// What the agent of [`kept_by`] is told when it uses `r`, once the page is as `now` and
    /// nobody took a snapshot of that.
    fn used(
        snapshotter: &Snapshotter,
        browser: &FakeBrowser,
        now: &Page,
        r: &str,
    ) -> Result<RefEntry, String> {
        *browser.now.lock().unwrap() = Some(now.payload());
        let agent = AgentId::from_wire(Some("one"));
        block_on(as_external_agent(agent, snapshotter.ref_to_use(browser, r)))
    }

    #[test]
    fn a_ref_is_judged_when_it_is_used() {
        let list = orders(&[(20, "Ann"), (30, "Bob")]);
        let start = || {
            let (browser, snapshotter) =
                (FakeBrowser::with_captures([list.payload()]), snapshotter());
            kept_by("one", &snapshotter, &browser);
            (browser, snapshotter)
        };
        let (browser, snapshotter) = start();
        assert_eq!(
            used(&snapshotter, &browser, &list, "r1")
                .unwrap()
                .backend_node_id,
            21
        );
        // The row was looked at, and the page was not read once more.
        let captures = |browser: &FakeBrowser| {
            let calls = browser.calls();
            calls
                .iter()
                .filter(|call| call.starts_with("(\"capture\""))
                .count()
        };
        assert_eq!(captures(&browser), 1);

        // A list that is scrolled puts other rows into its elements.
        let filled = orders(&[(20, "Bob"), (30, "Ann")]);
        let error = used(&snapshotter, &browser, &filled, "r1").unwrap_err();
        assert!(error.contains("Nothing was done"), "{error}");
        assert!(
            error.ends_with("The button is r4 now: \"Delete\"."),
            "{error}"
        );
        assert_eq!(
            used(&snapshotter, &browser, &filled, "r4")
                .unwrap()
                .backend_node_id,
            31
        );
        // It says again what it did.
        assert_eq!(
            used(&snapshotter, &browser, &list, "r1")
                .unwrap()
                .backend_node_id,
            21
        );

        // The page drew the list anew.
        let (browser, snapshotter) = start();
        let anew = orders(&[(60, "Ann"), (70, "Bob")]);
        assert_eq!(
            used(&snapshotter, &browser, &anew, "r2")
                .unwrap()
                .backend_node_id,
            71
        );
        assert_eq!(captures(&browser), 2);
        let error = used(&snapshotter, &browser, &orders(&[(60, "Cid")]), "r2").unwrap_err();
        assert!(error.ends_with("Call browser_snapshot."), "{error}");
        assert!(
            used(&snapshotter, &browser, &list, "r99")
                .unwrap_err()
                .starts_with("unknown ref")
        );
    }

    /// The user has another tab in front, or the tab went on to another page.
    #[test]
    fn a_ref_waits_for_its_page_while_another_one_is_here() {
        let list = orders(&[(20, "Ann"), (30, "Bob")]);
        let browser = FakeBrowser::with_captures([list.payload()]);
        let snapshotter = snapshotter();
        kept_by("one", &snapshotter, &browser);
        let number = std::mem::take(&mut *browser.taken.lock().unwrap());
        // Its elements have the same numbers.
        let error = used(&snapshotter, &browser, &orders(&[(20, "Cid")]), "r1").unwrap_err();
        assert!(error.contains("is from another tab"), "{error}");
        assert!(error.contains("Nothing was done"), "{error}");
        // Nobody was shown the other page, so it keeps no elements for it.
        assert_eq!(*browser.taken.lock().unwrap(), Value::Null);
        *browser.taken.lock().unwrap() = number;
        let back = used(&snapshotter, &browser, &list, "r1").unwrap();
        assert_eq!(back.backend_node_id, 21);
    }

    #[test]
    fn a_ref_of_another_reader_is_not_judged() {
        let list = orders(&[(20, "Ann"), (30, "Bob")]);
        let browser = FakeBrowser::with_captures([(); 3].map(|()| list.payload()));
        let snapshotter = snapshotter();
        kept_by("one", &snapshotter, &browser);
        kept_by("two", &snapshotter, &browser);
        let error = used(&snapshotter, &browser, &list, "r1").unwrap_err();
        assert!(
            error.contains("another agent read this page last"),
            "{error}"
        );
        // A caller whose refs start from r1 each time.
        snap(&snapshotter, &browser, false);
        let filled = orders(&[(20, "Bob"), (30, "Ann")]);
        *browser.now.lock().unwrap() = Some(filled.payload());
        let calls = browser.calls().len();
        assert!(block_on(snapshotter.ref_to_use(&browser, "r1")).is_ok());
        assert_eq!(browser.calls().len(), calls);
    }

    /// What is told about the old ref of each control when the page goes from `before` to
    /// `after`, from the end of the refusal.
    fn hints(before: &Page, after: &Page) -> Vec<String> {
        let browser = FakeBrowser::with_captures([before.payload(), after.payload()]);
        let snapshotter = snapshotter();
        let old = refs_with(&kept_by("one", &snapshotter, &browser).tree, "[ref=");
        kept_by("one", &snapshotter, &browser);
        let told = |r: &String| match used(&snapshotter, &browser, after, r) {
            Ok(_) => String::new(),
            Err(error) => error.split_once("Nothing was done. ").unwrap().1.to_owned(),
        };
        old.iter().map(told).collect()
    }

    #[test]
    fn a_refusal_names_the_ref_that_is_meant_now() {
        // The first box was ticked, and the page drew the filter anew with other counts.
        let before = buttons(&[(10, "Acme (12)"), (11, "Bolt (7)"), (12, "Core (3)")]);
        let after = buttons(&[(20, "Acme (12)"), (21, "Bolt (5)"), (22, "Core (2)")]);
        let counted = "A number in its name changed.";
        assert_eq!(
            hints(&before, &after),
            [
                String::new(),
                format!("The button is r4 now: \"Bolt (5)\". {counted}"),
                format!("The button is r5 now: \"Core (2)\". {counted}"),
            ]
        );
        let toggled = hints(&buttons(&[(10, "Follow")]), &buttons(&[(10, "Unfollow")]));
        assert_eq!(toggled, ["Its element is r2 now: button \"Unfollow\"."]);
        // An amount in the row.
        let cart = |amount: &str| {
            let mut page = orders(&[(20, "Shoe"), (30, "Hat")]);
            page.text(20, amount);
            page
        };
        assert_eq!(
            hints(&cart("1"), &cart("2")),
            [
                "Its element is r3 now: button \"Delete\". Its row says now: \"Shoe Delete 2\".",
                ""
            ]
        );
    }

    /// A queue that shows one ticket at a time.
    #[test]
    fn a_refusal_tells_the_row_of_another_record_or_names_no_ref() {
        let queue = |id: u64, about: &str, ticket: &str| {
            let mut page = Page::new();
            page.el(2, id, "listitem", "", [0.0, 0.0, 900.0, 50.0]);
            page.text(id, about);
            page.text(id, ticket);
            page.el(id, id + 1, "button", "Close", [700.0, 0.0, 100.0, 40.0]);
            page
        };
        let told = |about: &str, to: u64| {
            let next = queue(to, about, "Ticket #4813");
            hints(&queue(20, about, "Ticket #4812"), &next).remove(0)
        };
        let named = "Its element is r2 now: button \"Close\". Its row says now:";
        assert_eq!(
            told("Open", 20),
            format!("{named} \"Open Ticket #4813 Close\".")
        );
        // A long row is cut where the number that changed can still be read.
        let long = told(&"word ".repeat(40), 20);
        assert!(long.contains("Ticket #4813"), "{long}");
        assert!(long.len() < named.len() + 100, "{long}");
        assert_eq!(told("Open", 60), "Call browser_snapshot.");
    }

    #[test]
    fn a_refusal_names_no_ref_for_a_row_whose_place_the_next_one_took() {
        let numbered = |numbers: &[u64]| {
            let names: Vec<_> = numbers.iter().map(|n| format!("Order {n}")).collect();
            let rows = [20, 30, 40]
                .into_iter()
                .zip(names.iter().map(String::as_str));
            orders(&rows.collect::<Vec<_>>())
        };
        assert_eq!(
            hints(&numbered(&[1, 2, 3]), &numbered(&[2, 3])),
            [
                "Call browser_snapshot.",
                "The button is r4 now: \"Delete\".",
                "The button is r5 now: \"Delete\"."
            ]
        );
    }

    /// Two offers that end at a time, with a clock in plain text.
    #[test]
    fn a_clock_in_a_row_refuses_one_press_at_most() {
        // With its digits in the same element, and in a new one each second.
        for anew in [false, true] {
            let offers = |names: [&str; 2], second: u64| {
                let mut page = Page::new();
                for (at, name) in names.into_iter().enumerate() {
                    let (id, y) = (20 + 10 * at as u64, 50.0 * at as f64);
                    page.el(2, id, "listitem", "", [0.0, y, 900.0, 50.0]);
                    page.text(id, name);
                    page.el(id, id + 1, "generic", "", [300.0, y, 200.0, 40.0]);
                    page.text(id + 1, "Ends in");
                    let digits = if anew {
                        10 * second + at as u64
                    } else {
                        id + 2
                    };
                    page.el(id + 1, digits, "generic", "", [400.0, y, 100.0, 40.0]);
                    page.text(digits, &format!("0{}:13:{second}", 2 - at));
                    page.el(id, id + 3, "button", "Buy", [700.0, y, 100.0, 40.0]);
                }
                page
            };
            for names in [["Shoe", "Hat"], ["Shoe", "Shoe"]] {
                let browser = FakeBrowser::with_captures([offers(names, 45).payload()]);
                let snapshotter = snapshotter();
                kept_by("one", &snapshotter, &browser);
                let first = offers(names, 44);
                let refused = as_it_goes_on(&browser, [&first, &offers(names, 43)], || {
                    used(&snapshotter, &browser, &first, "r1").map(drop)
                });
                let error = refused.unwrap_err();
                assert!(
                    error.ends_with(
                        "Its element is r3 now: button \"Buy\". Its row says now: \"Shoe Ends in 02:13:44 Buy\"."
                    ),
                    "{error}"
                );
                let entry = used(&snapshotter, &browser, &offers(names, 43), "r3");
                assert_eq!(entry.unwrap().backend_node_id, 23, "{names:?} {anew}");
                *browser.now.lock().unwrap() = Some(offers(names, 42).payload());
                let tree = kept_by("one", &snapshotter, &browser).tree;
                assert_eq!(refs_with(&tree, "Buy")[0], "r3");
                // The other words of the row still count.
                let other = offers(["Cap", names[1]], 41);
                assert!(used(&snapshotter, &browser, &other, "r3").is_err());
            }
        }
    }

    /// A list is filtered to one card. With the filter gone its element holds another one.
    #[test]
    fn a_ref_is_refused_when_a_second_control_of_its_name_came() {
        // The button stands in the card, or in a part of it that is alike in each of them.
        for part in ["", "generic", "listitem"] {
            let cards = |names: &[&str]| {
                let mut page = Page::new();
                for (at, name) in names.iter().enumerate() {
                    let (id, y) = (20 + 10 * at as u64, 100.0 * at as f64);
                    page.el(2, id, "generic", "", [0.0, y, 900.0, 40.0]);
                    page.text(id, name);
                    let mut holder = id;
                    if !part.is_empty() {
                        holder = id + 1;
                        page.el(id, holder, part, "", [0.0, y, 90.0, 40.0]);
                        page.text(holder, "Status: open");
                    }
                    page.el(holder, id + 2, "button", "Delete", [0.0, y, 90.0, 40.0]);
                }
                page
            };
            let browser = FakeBrowser::with_captures([cards(&["Dora"]).payload()]);
            let snapshotter = snapshotter();
            kept_by("one", &snapshotter, &browser);
            let all = cards(&["Anna", "Bert", "Dora"]);
            let error = used(&snapshotter, &browser, &all, "r1").unwrap_err();
            assert!(
                error.ends_with("The button is r4 now: \"Delete\"."),
                "{part}: {error}"
            );
            let entry = used(&snapshotter, &browser, &all, "r4").unwrap();
            assert_eq!(entry.backend_node_id, 42, "{part}");
        }
    }

    #[test]
    fn a_refusal_names_no_ref_when_none_or_several_can_be_meant() {
        let none = "Call browser_snapshot.";
        // The next pages, the row that moved up, and another item in the element of the last.
        let pages = |names: [&str; 3]| {
            let mut page = Page::new();
            for (at, name) in names.into_iter().enumerate() {
                page.el(
                    2,
                    10 + at as u64,
                    "link",
                    name,
                    [0.0, 50.0 * at as f64, 90.0, 40.0],
                );
            }
            page
        };
        let (first, next) = (
            ["Page 1", "Page 2", "Page 3"],
            ["Page 4", "Page 5", "Page 6"],
        );
        assert_eq!(hints(&pages(first), &pages(next)), [none; 3]);
        assert_eq!(
            hints(&pages(["Ann", "Bob", "Cid"]), &pages(next)),
            [none; 3]
        );
        let (two, one) = (orders(&[(20, "Ann"), (30, "Bob")]), orders(&[(20, "Bob")]));
        assert_eq!(
            hints(&two, &one),
            [none, "The button is r3 now: \"Delete\"."]
        );
    }

    #[test]
    fn what_moves_by_itself_in_a_row_leaves_the_refs_of_its_buttons() {
        let uploads = |done: &str, age: &str| {
            let mut page = Page::new();
            for (at, file) in ["a.pdf", "b.pdf"].into_iter().enumerate() {
                let (id, y) = (20 + 20 * at as u64, 100.0 * at as f64);
                let place = [0.0, y, 90.0, 40.0];
                page.el(2, id, "listitem", "", place);
                page.text(id, file);
                page.el(id, id + 1, "progressbar", "", place)["value"] = json!({ "value": done });
                page.el(id, id + 2, "timer", "", place);
                page.text(id + 2, &format!("00:0{done}"));
                page.el(id, id + 3, "status", "", place);
                page.text(id + 3, &format!("{done} of 9 parts"));
                page.text(id, &format!("{done} {age}"));
                // The name of a cell is all that is in it.
                page.el(id, id + 4, "cell", &format!("Started {done} s ago"), place);
                page.text(id + 4, "Started");
                page.el(id + 4, id + 5, "time", "", place);
                page.text(id + 5, &format!("{done} s ago"));
                // A clock that names its time, and a text that a style hides.
                let clock = page.el(id, id + 6, "time", "", place);
                (clock["before"], clock["moves"]) = (json!({ "value": done }), json!(true));
                page.el(id, id + 7, "generic", "", place);
                page.text(id + 7, &format!("Copied {done} times"));
                page.style(id + 7, 0, S_HIDDEN);
                page.el(id, id + 9, "button", "Cancel", place);
            }
            page
        };
        let (old, new, refused) = refs_then(
            &uploads("4", "s ago"),
            &uploads("5", "minutes ago"),
            "Cancel",
        );
        assert_eq!((old, refused), (new, vec![false; 2]));
    }

    #[test]
    fn a_time_tells_rows_apart_when_nothing_else_does() {
        let hours = |times: &[&str], named: bool| {
            let mut page = Page::new();
            for (at, time) in times.iter().enumerate() {
                let (id, y) = (20 + 10 * at as u64, 100.0 * at as f64);
                page.el(2, id, "listitem", "", [0.0, y, 900.0, 40.0]);
                let node = page.el(id, id + 1, "time", "", [0.0, y, 90.0, 40.0]);
                if named {
                    node["before"] = json!({ "value": format!("2026-12-28T{time}") });
                    page.text(id + 1, "today");
                } else {
                    page.text(id + 1, time);
                }
                page.el(id, id + 2, "button", "Book", [100.0, y, 90.0, 40.0]);
            }
            page
        };
        for named in [false, true] {
            let (_, _, refused) = refs_then(
                &hours(&["10:30", "11:00"], named),
                &hours(&["11:00", "10:30"], named),
                "Book",
            );
            assert_eq!(refused, [true; 2], "{named}");
            let (_, _, refused) =
                refs_then(&hours(&["10:30"], named), &hours(&["11:00"], named), "Book");
            assert_eq!(refused, [true], "{named}");
        }
    }

    #[test]
    fn a_time_of_day_is_a_word_of_a_row_with_a_name() {
        let visits = |time: &str| {
            let mut page = orders(&[(20, "Dr. Ann"), (30, "Dr. Bob")]);
            for (id, time) in [(20, time), (30, "11:00")] {
                page.el(id, id + 5, "time", "", [300.0, 50.0, 90.0, 40.0]);
                page.text(id + 5, time);
            }
            page
        };
        let (_, _, refused) = refs_then(&visits("10:30"), &visits("14:00"), "Delete");
        assert_eq!(refused, [true, false]);
    }

    #[test]
    fn what_is_out_of_view_still_tells_a_row() {
        let table = |names: [&str; 2]| {
            let mut page = orders(&[(20, "Row"), (30, "Row")]);
            for (id, name) in [(20, names[0]), (30, names[1])] {
                page.el(id, id + 5, "cell", name, [-500.0, 60.0, 90.0, 40.0]);
            }
            page
        };
        let (_, _, refused) = refs_then(&table(["Ann", "Bob"]), &table(["Bob", "Ann"]), "Delete");
        assert_eq!(refused, [true; 2]);
    }

    #[test]
    fn a_control_that_is_alone_in_its_part_of_the_page_does_not_go_by_the_text_there() {
        let site = |found: &str| {
            let mut page = Page::new();
            let place = [0.0, 0.0, 90.0, 40.0];
            page.el(2, 10, "banner", "", place);
            page.el(10, 11, "link", "Sign in", place);
            page.el(2, 20, "main", "", place);
            page.el(20, 21, "searchbox", "Find", place);
            page.text(20, found);
            page.el(20, 22, "link", "Sign in", place);
            page.el(2, 30, "dialog", "", place);
            page.text(30, found);
            page.el(30, 31, "link", "Sign in", place);
            page
        };
        let (old, new, refused) = refs_then(&site("Nothing yet"), &site("Three shoes"), "Sign in");
        assert_eq!((old, refused), (new, vec![false; 3]));
        // Two menus, one of them in a box with the main part.
        let menus = |found: &str| {
            let mut page = Page::new();
            let place = [0.0, 0.0, 90.0, 40.0];
            page.el(2, 9, "generic", "", place);
            page.el(9, 10, "navigation", "", place);
            page.el(10, 11, "link", "About", place);
            page.el(9, 20, "main", "", place);
            page.text(20, found);
            page.el(2, 30, "navigation", "", place);
            page.text(30, "More");
            page.el(30, 31, "link", "About", place);
            page
        };
        let (old, new, refused) = refs_then(&menus("One"), &menus("Two"), "About");
        assert_eq!((old, refused), (new, vec![false; 2]));
    }

    #[test]
    fn only_the_words_near_a_control_count_in_a_large_place() {
        let page = |last: &str| {
            let mut page = Page::new();
            let place = [0.0, 0.0, 90.0, 40.0];
            for (id, title) in [(20, "Letters"), (30, "Bills")] {
                page.el(2, id, "generic", "", place);
                page.text(id, title);
                page.el(id, id + 1, "button", "Save", place);
            }
            for line in 0..50 {
                page.text(30, &format!("Line {line}"));
            }
            page.text(30, last);
            page
        };
        let (old, new, refused) = refs_then(&page("One"), &page("Two"), "Save");
        assert_eq!((old, refused), (new, vec![false; 2]));
    }

    /// A form or a list inside a card holds its buttons, and its title stands outside of that.
    #[test]
    fn a_part_of_a_card_does_not_stand_for_the_card() {
        for role in ["form", "listitem"] {
            let cards = |titles: [&str; 2]| {
                let mut page = Page::new();
                for (at, title) in titles.into_iter().enumerate() {
                    let (id, y) = (20 + 10 * at as u64, 100.0 * at as f64);
                    page.el(2, id, "generic", "", [0.0, y, 900.0, 40.0]);
                    page.text(id, title);
                    page.el(id, id + 1, role, "", [0.0, y, 90.0, 40.0]);
                    page.text(id + 1, ["One left", "Two left"][at]);
                    page.el(id + 1, id + 2, "button", "Buy", [0.0, y, 90.0, 40.0]);
                }
                page
            };
            let (_, _, refused) = refs_then(&cards(["Shoe", "Hat"]), &cards(["Cap", "Hat"]), "Buy");
            assert_eq!(refused, [true, false], "{role}");
        }
    }

    #[test]
    fn a_control_that_means_the_same_again_gets_its_ref_back() {
        let page = |name: &str| buttons(&[(10, name)]).payload();
        let captures = ["Save", "Saving...", "Save", "Saving..."].map(page);
        let browser = FakeBrowser::with_captures(captures);
        let snapshotter = snapshotter();
        let refs = [(); 4].map(|()| {
            let tree = kept_by("one", &snapshotter, &browser).tree;
            refs_with(&tree, "button").remove(0)
        });
        assert_eq!(refs, ["r1", "r2", "r1", "r2"]);
    }

    #[test]
    fn a_control_keeps_its_ref_when_a_second_one_of_its_name_comes_and_goes() {
        let page = |help: bool| {
            let mut page = orders(&[(20, "Ann")]);
            if help {
                page.el(2, 30, "generic", "", [0.0, 600.0, 900.0, 50.0]);
                page.text(30, "Help");
                page.el(30, 31, "button", "Delete", [700.0, 600.0, 100.0, 40.0]);
            }
            page.payload()
        };
        let browser = FakeBrowser::with_captures([false, true, false, true].map(page));
        let snapshotter = snapshotter();
        let refs =
            [(); 4].map(|()| refs_with(&kept_by("one", &snapshotter, &browser).tree, "Delete"));
        assert_eq!(refs[..3], [vec!["r1"], vec!["r1", "r2"], vec!["r1"]]);
        assert_eq!(refs[3], ["r1", "r2"]);
    }

    /// The buttons of a table stand in a column of their own, so a row says nothing of them.
    #[test]
    fn a_button_that_nothing_tells_from_the_next_goes_by_all_around_it() {
        let table = |names: [&str; 2]| {
            let mut page = Page::new();
            page.el(2, 10, "generic", "", [0.0, 0.0, 400.0, 200.0]);
            page.el(2, 11, "generic", "", [400.0, 0.0, 400.0, 200.0]);
            for (at, name) in names.into_iter().enumerate() {
                let (id, y) = (20 + at as u64, 50.0 * at as f64);
                page.text(10, name);
                page.el(11, id, "button", "Delete", [400.0, y, 100.0, 40.0]);
            }
            page
        };
        let (_, _, refused) = refs_then(&table(["Ann", "Bob"]), &table(["Bob", "Ann"]), "Delete");
        assert_eq!(refused, [true; 2]);
        let (_, _, refused) = refs_then(&table(["Ann", "Bob"]), &table(["Ann", "Bob"]), "Delete");
        assert_eq!(refused, [false; 2]);
    }

    /// The same link stands in the head and in the foot of a page.
    #[test]
    fn a_link_in_a_menu_keeps_its_ref_when_the_page_below_changes() {
        let site = |article: &str| {
            let mut page = Page::new();
            page.el(2, 9, "generic", "", [0.0, 0.0, 900.0, 400.0]);
            page.el(9, 10, "banner", "", [0.0, 0.0, 900.0, 50.0]);
            page.el(10, 11, "link", "About", [0.0, 0.0, 100.0, 40.0]);
            page.el(10, 12, "link", "Shop", [200.0, 0.0, 100.0, 40.0]);
            page.text(9, article);
            page.el(2, 20, "contentinfo", "", [0.0, 500.0, 900.0, 50.0]);
            page.el(20, 21, "link", "About", [0.0, 500.0, 100.0, 40.0]);
            page
        };
        let (old, new, refused) = refs_then(&site("One"), &site("Two"), "About");
        assert_eq!((old, refused), (new, vec![false; 2]));
    }

    /// Each row has its buttons in a menu of its own, and only the first one has "Publish".
    #[test]
    fn a_menu_inside_a_row_does_not_stand_for_the_row() {
        let list = |names: [&str; 2]| {
            let mut page = Page::new();
            for (at, name) in names.into_iter().enumerate() {
                let (id, y) = (20 + 10 * at as u64, 50.0 * at as f64);
                page.el(2, id, "generic", "", [0.0, y, 900.0, 50.0]);
                page.text(id, name);
                page.el(id, id + 1, "navigation", "", [500.0, y, 400.0, 50.0]);
                page.el(id + 1, id + 2, "button", "Delete", [700.0, y, 100.0, 40.0]);
                if at == 0 {
                    page.el(id + 1, id + 3, "button", "Publish", [500.0, y, 100.0, 40.0]);
                }
            }
            page
        };
        let (_, _, refused) = refs_then(&list(["Ann", "Bob"]), &list(["Carl", "Bob"]), "Delete");
        assert_eq!(refused, [true, false]);
    }

    /// Two people in a form, each with a field for the name, a choice and a "Remove".
    fn people(fields: [Value; 2]) -> Page {
        let mut page = Page::new();
        for (at, field) in fields.into_iter().enumerate() {
            let (id, y) = (20 + 10 * at as u64, 100.0 * at as f64);
            page.el(2, id, "generic", "", [0.0, y, 900.0, 50.0]);
            page.text(id, ["First", "Second"][at]);
            let node = page.el(id, id + 1, "textbox", "Name", [100.0, y, 100.0, 40.0]);
            for (key, value) in field.as_object().unwrap() {
                node[key] = json!({ "value": value });
            }
            page.el(id, id + 2, "button", "Remove", [700.0, y, 100.0, 40.0]);
        }
        page
    }

    #[test]
    fn what_an_agent_typed_leaves_the_refs_of_the_row_and_another_text_does_not() {
        let empty = || people([json!({}), json!({})]);
        let typed = people([json!({ "value": "Ann", "before": "" }), json!({})]);
        for text in ["Name", "Remove"] {
            let (old, new, refused) = refs_then(&empty(), &typed, text);
            assert_eq!((old, refused), (new, vec![false; 2]), "{text}");
        }
        // The page put another person into the row.
        let other = people([json!({ "value": "Bob" }), json!({})]);
        for text in ["Name", "Remove"] {
            let (_, _, refused) = refs_then(&typed, &other, text);
            assert_eq!(refused, [true, false], "{text}");
        }
    }

    #[test]
    fn a_masked_value_or_a_choice_leaves_the_refs_of_its_row() {
        let secret = |value: &str| people([json!({ "value": value }), json!({})]);
        let (_, _, refused) = refs_then(&secret("•••"), &secret("•••••"), "Remove");
        assert_eq!(refused, [false; 2]);
        let choice = |value: &str| {
            let mut page = people([json!({}), json!({})]);
            let node = page.el(20, 25, "combobox", "Role", [300.0, 0.0, 100.0, 40.0]);
            node["value"] = json!({ "value": value });
            page
        };
        let (_, _, refused) = refs_then(&choice("Guest"), &choice("Host"), "[ref=");
        assert_eq!(refused, [false; 5]);
    }

    #[test]
    fn a_ref_number_is_never_given_out_again() {
        let list = orders(&[(20, "Ann"), (30, "Bob")]);
        let browser = FakeBrowser::with_captures([(); 4].map(|()| list.payload()));
        let snapshotter = snapshotter();
        let first = kept_by("one", &snapshotter, &browser);
        let same = kept_by("one", &snapshotter, &browser);
        assert_eq!(first.document, same.document);
        assert_eq!(first.tree, same.tree);
        // A new document starts its elements from the same numbers.
        *browser.taken.lock().unwrap() = Value::Null;
        let next = kept_by("one", &snapshotter, &browser);
        // Another agent read the page in between.
        let theirs = kept_by("two", &snapshotter, &browser);
        let documents = [same.document, next.document, theirs.document];
        assert_eq!(documents, [1, 2, 3]);
        let refs = [same, next, theirs].map(|snap| refs_with(&snap.tree, "Delete"));
        assert_eq!(refs, [["r1", "r2"], ["r3", "r4"], ["r5", "r6"]]);
        let unknown = block_on(snapshotter.act_on_ref(&browser, "r99", RefAction::Click));
        assert!(unknown.unwrap_err().starts_with("unknown ref"));
    }

    #[test]
    fn no_new_mark_when_url_changes() {
        let before = buttons(&[(10, "Add")]);
        let mut after = buttons(&[(10, "Add"), (12, "Undo")]);
        after.url = "https://shop.test/cart".to_owned();
        let browser = FakeBrowser::with_captures([before.payload(), after.payload()]);
        let snapshotter = snapshotter();

        snap(&snapshotter, &browser, false);
        let second = snap(&snapshotter, &browser, false);

        assert_eq!(second.stats.new_refs, 0);
    }

    #[test]
    fn filtered_and_full_snapshots_are_not_compared() {
        let page = buttons(&[(10, "Add"), (11, "Remove")]);
        let mut more = buttons(&[(10, "Add"), (11, "Remove")]);
        more.el(2, 12, "button", "Far below", [0.0, 2000.0, 100.0, 40.0]);
        let browser = FakeBrowser::with_captures([page.payload(), more.payload(), more.payload()]);
        let snapshotter = snapshotter();

        snap(&snapshotter, &browser, false);
        let full = snap(&snapshotter, &browser, true);
        let full_again = snap(&snapshotter, &browser, true);

        assert_eq!(full.stats.refs, 3);
        assert_eq!(full.stats.new_refs, 0);
        // Same mode twice: nothing appeared in between.
        assert_eq!(full_again.stats.new_refs, 0);
    }

    // --- settle retry ---

    #[test]
    fn waits_and_rereads_when_all_controls_read_as_offscreen() {
        let unsettled = buttons(&[(10, "Add")]);
        let mut unsettled_payload = unsettled.payload();
        unsettled_payload["layout"]["documents"][0]["layout"]["bounds"][1] =
            json!([0, 4000, 100, 40]);
        let settled = buttons(&[(10, "Add")]);
        let browser = FakeBrowser::with_captures([unsettled_payload, settled.payload()]);

        let result = snap(&snapshotter(), &browser, false);

        assert_eq!(result.stats.refs, 1);
        let captures = browser
            .calls()
            .iter()
            .filter(|call| call.starts_with("(\"capture\""))
            .count();
        assert_eq!(captures, 2);
    }

    #[test]
    fn returns_first_result_when_reread_still_has_no_refs() {
        let mut page = Page::new();
        page.el(2, 3, "button", "Below", [0.0, 1000.0, 100.0, 40.0]);
        let mut later = Page::new();
        later.el(2, 3, "button", "Below", [0.0, 1000.0, 100.0, 40.0]);
        later.el(2, 4, "button", "Also below", [0.0, 1100.0, 100.0, 40.0]);
        let browser = FakeBrowser::with_captures([page.payload(), later.payload()]);

        let result = snap(&snapshotter(), &browser, false);

        assert_eq!(result.stats.offscreen, 1);
    }

    #[test]
    fn a_page_that_loaded_a_while_ago_is_not_reread() {
        let mut page = Page::new();
        page.el(2, 3, "button", "Below", [0.0, 1000.0, 100.0, 40.0]);
        let browser = FakeBrowser::with_captures([page.payload()]);
        let opts = SnapshotOptions {
            settled: true,
            ..SnapshotOptions::default()
        };

        let result = block_on(snapshotter().take_snapshot(&browser, opts)).unwrap();

        assert_eq!(result.stats.offscreen, 1);
        assert_eq!(browser.calls().len(), 2); // capture + setRefs
    }

    #[test]
    fn full_snapshot_does_not_reread() {
        let mut page = Page::new();
        page.el(
            2,
            3,
            "heading",
            "Nothing to act on",
            [0.0, 0.0, 300.0, 40.0],
        );
        let browser = FakeBrowser::with_captures([page.payload()]);

        snap(&snapshotter(), &browser, true);

        assert_eq!(browser.calls().len(), 2); // capture + setRefs
    }

    // --- page script calls ---

    #[test]
    fn passes_limits_to_capture_and_registers_ref_elements_on_page() {
        let page = buttons(&[(10, "Add"), (11, "Remove")]);
        let browser = FakeBrowser::with_captures([page.payload()]);
        let snapshotter = snapshotter();

        snap(&snapshotter, &browser, false);

        let calls = browser.calls();
        assert_eq!(
            calls[0],
            "(\"capture\", {\"maskSecrets\":false,\"maxShadowDepth\":5,\"maxScannedElements\":10000,\"maxFrameDepth\":5,\"maxFrames\":24})"
        );
        let registered: Value = serde_json::from_str(
            calls[1]
                .strip_prefix("(\"setRefs\", ")
                .and_then(|rest| rest.rsplit_once(", "))
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(registered, json!({ "r1": 10, "r2": 11 }));

        assert_eq!(
            snapshotter.ref_for_backend_node_id(11).as_deref(),
            Some("r2")
        );
        assert_eq!(snapshotter.ref_for_backend_node_id(99), None);
        let entry = snapshotter.ref_entry("r1").unwrap();
        assert_eq!(
            (entry.role.as_str(), entry.name.as_str()),
            ("button", "Add")
        );
    }

    /// Every document gets the number of the snapshot with its refs, and gets it back with
    /// each ref. No two snapshots have the same, of whatever tab.
    #[test]
    fn a_ref_carries_the_number_of_its_snapshot_to_the_page() {
        let number = |call: &str, before: &str| -> u64 {
            let (_, rest) = call.split_once(before).unwrap();
            let digits = rest.split(|c: char| !c.is_ascii_digit()).next().unwrap();
            digits.parse().unwrap()
        };
        let one_tab = || {
            let (top, inside) = page_with_foreign_frame();
            let browser = FakeBrowser::with_captures([top]).with_actions([json!({ "ok": true })]);
            browser.frame_captures.lock().unwrap().push_back(inside);
            let answer = json!({ "ok": true });
            browser.frame_actions.lock().unwrap().push_back(answer);
            let snapshotter = snapshotter();
            snap(&snapshotter, &browser, false);
            block_on(snapshotter.focus_ref(&browser, "r1")).unwrap();
            block_on(snapshotter.focus_ref(&browser, "f1r1")).unwrap();
            let page = browser.calls.lock().unwrap().clone();
            let frame = browser.frame_calls.lock().unwrap().clone();
            let numbers = [
                number(&page[1], "}, "),
                number(&page[2], "\"taken\":"),
                number(&frame[1].1, "}, "),
                number(&frame[2].1, "\"taken\":"),
            ];
            assert_eq!(numbers, [numbers[0]; 4]);
            numbers[0]
        };
        assert_ne!(one_tab(), one_tab());
    }

    /// An agent that read another tab and forgot to name it: the refs here are another one's.
    #[test]
    fn a_ref_of_a_named_tab_is_refused_without_the_tab() {
        let page = buttons(&[(10, "Add")]);
        let browser =
            FakeBrowser::with_captures([page.payload()]).with_actions([json!({ "ok": true })]);
        let snapshotter = snapshotter();
        snap(&snapshotter, &browser, false);
        let agent = || AgentId::from_wire(Some("two"));
        let focus = || {
            block_on(as_external_agent(
                agent(),
                snapshotter.focus_ref(&browser, "r1"),
            ))
        };
        // One that never read anything has to look first.
        let refused = focus().unwrap_err();
        assert!(refused.contains("call browser_snapshot"), "{refused}");
        block_on(as_external_agent(agent(), async {
            snapshotter.read_another_tab();
        }));
        let refused = focus().unwrap_err();
        assert!(refused.contains("Give the tab of the ref"), "{refused}");
        // The one that read this page goes on.
        assert_eq!(block_on(snapshotter.focus_ref(&browser, "r1")), Ok(()));
        snapshotter.forget_refs();
        let gone = block_on(snapshotter.focus_ref(&browser, "r1")).unwrap_err();
        assert!(gone.starts_with("unknown ref"), "{gone}");
    }

    /// Two agents that share a tab: the refs of the first one are stale once the second
    /// one read the page, and nothing is asked of the page with them.
    #[test]
    fn a_ref_is_refused_once_another_agent_took_a_snapshot() {
        let page = buttons(&[(10, "Add"), (11, "Remove")]);
        let browser = FakeBrowser::with_captures([(); 3].map(|()| page.payload()))
            .with_actions([(); 2].map(|()| json!({ "ok": true })));
        let snapshotter = snapshotter();
        let by = |name: &str| AgentId::from_wire(Some(name));
        let read = |name| {
            let taken = snapshotter.take_snapshot(&browser, SnapshotOptions::default());
            block_on(as_external_agent(by(name), taken)).unwrap();
        };
        let focus = |name| {
            block_on(as_external_agent(
                by(name),
                snapshotter.focus_ref(&browser, "r1"),
            ))
        };
        read("one");
        read("two");
        let told = async { snapshotter.no_ref("r9") };
        let told = block_on(as_external_agent(by("one"), told));
        assert!(told.contains("another agent read this page last"), "{told}");
        let asked = browser.calls().len();
        let refused = focus("one").unwrap_err();
        assert!(
            refused.contains("another agent read this page last"),
            "{refused}"
        );
        assert_eq!(browser.calls().len(), asked);
        assert_eq!(focus("two"), Ok(()));
        read("one");
        assert_eq!(focus("one"), Ok(()));
    }

    #[test]
    fn new_snapshot_discards_previous_refs() {
        let browser = FakeBrowser::with_captures([
            buttons(&[(10, "Add"), (11, "Remove")]).payload(),
            buttons(&[(11, "Remove")]).payload(),
        ]);
        let snapshotter = snapshotter();

        snap(&snapshotter, &browser, false);
        snap(&snapshotter, &browser, false);

        assert_eq!(snapshotter.ref_entry("r1").unwrap().name, "Remove");
        assert!(snapshotter.ref_entry("r2").is_none());
    }

    #[test]
    fn reads_script_reply_even_as_json_string() {
        let page = buttons(&[(10, "Add")]);
        let browser = FakeBrowser::with_captures([Value::String(page.payload().to_string())]);

        assert_eq!(snap(&snapshotter(), &browser, false).stats.refs, 1);
    }

    #[test]
    fn unreadable_reply_returns_error_without_panic() {
        for bad in [
            json!("not json"),
            json!(42),
            json!({ "nodes": "nope" }),
            json!({ "nodes": [{ "nodeId": 7 }] }),
            json!({ "layout": { "documents": [{ "nodes": { "backendNodeId": [-1] } }] } }),
        ] {
            let browser = FakeBrowser::with_captures([bad]);
            let error = block_on(snapshotter().take_snapshot(&browser, SnapshotOptions::default()))
                .unwrap_err();
            assert!(
                error.starts_with("the page script returned something unreadable"),
                "{error}"
            );
        }

        // An empty answer is an empty page, not an error.
        let browser = FakeBrowser::with_captures([json!({})]);
        let empty = snap(&snapshotter(), &browser, false);
        assert_eq!(empty.tree, "");
        assert_eq!(empty.stats.refs, 0);
    }

    #[test]
    fn passes_browser_error_through_unchanged() {
        let browser = FakeBrowser::default();
        let error = block_on(snapshotter().take_snapshot(&browser, SnapshotOptions::default()))
            .unwrap_err();
        assert!(error.starts_with("no answer recorded"), "{error}");
    }

    #[test]
    fn finishes_even_when_child_list_cycles_or_is_too_deep() {
        let looped = json!({
            "nodes": [
                { "nodeId": "1", "role": { "value": "RootWebArea" }, "childIds": ["2", "2", "9"] },
                { "nodeId": "2", "backendDOMNodeId": 2, "role": { "value": "button" }, "name": { "value": "Loop" }, "childIds": ["1", "2"] }
            ]
        });
        let browser = FakeBrowser::with_captures([looped]);
        assert_eq!(
            snap(&snapshotter(), &browser, false).tree,
            lines(&["- RootWebArea", "  - button \"Loop\" [ref=r1]"])
        );

        let deep: Vec<Value> = (1..=5000)
            .map(|i| {
                json!({
                    "nodeId": i.to_string(), "role": { "value": "group" },
                    "childIds": [(i + 1).to_string()]
                })
            })
            .collect();
        let browser = FakeBrowser::with_captures([json!({ "nodes": deep })]);
        let tree = snap(&snapshotter(), &browser, false).tree;
        assert_eq!(tree.lines().count(), MAX_WALK_DEPTH + 1);
    }

    // --- actions ---

    fn ready() -> (Snapshotter, FakeBrowser) {
        let page = buttons(&[(10, "Add"), (11, "Remove")]);
        let browser = FakeBrowser::with_captures([page.payload()]);
        let snapshotter = snapshotter();
        snap(&snapshotter, &browser, false);
        (snapshotter, browser)
    }

    #[test]
    fn asks_page_for_ref_center_point_and_returns_it() {
        let (snapshotter, browser) = ready();
        let browser = browser.with_actions([json!(
            "{\"ok\":{\"x\":50,\"y\":20.5,\"left\":0,\"top\":0.5,\"width\":100,\"height\":40}}"
        )]);

        let point = block_on(snapshotter.point_for_ref(&browser, "r2")).unwrap();

        assert_eq!((point.x, point.y), (50.0, 20.5));
        assert_eq!(
            (point.left, point.top, point.width, point.height),
            (0.0, 0.5, 100.0, 40.0)
        );
        assert_eq!(
            browser.calls().last().unwrap(),
            "(\"act\", {\"ref\":\"r2\",\"action\":\"point\",\"value\":null})"
        );
    }

    #[test]
    fn unknown_ref_errors_without_asking_the_page() {
        let (snapshotter, browser) = ready();
        let before = browser.calls().len();

        let error = block_on(snapshotter.point_for_ref(&browser, "r9")).unwrap_err();

        assert_eq!(error, "unknown ref \"r9\" — call browser_snapshot first");
        assert_eq!(browser.calls().len(), before);
        assert!(block_on(snapshotter.focus_ref(&browser, "nope")).is_err());
    }

    #[test]
    fn ref_gone_from_page_returns_the_page_reported_error() {
        let (snapshotter, browser) = ready();
        let gone = "ref \"r1\" is no longer on the page — call browser_snapshot again";
        let browser = browser.with_actions([json!({ "error": gone })]);

        assert_eq!(
            block_on(snapshotter.point_for_ref(&browser, "r1")).unwrap_err(),
            gone
        );
    }

    #[test]
    fn small_actions_pass_name_and_value_to_script_and_return_result() {
        let (snapshotter, browser) = ready();
        let browser = browser.with_actions([
            json!({ "ok": true }),
            json!({ "ok": true }),
            json!({ "ok": "Add to cart" }),
        ]);

        block_on(snapshotter.focus_ref(&browser, "r1")).unwrap();
        let set = RefAction::SetValue("say \"hi\"".to_owned());
        assert_eq!(
            block_on(snapshotter.act_on_ref(&browser, "r1", set)),
            Ok(json!(true))
        );
        let text = block_on(snapshotter.act_on_ref(&browser, "r1", RefAction::Text));
        assert_eq!(text, Ok(json!("Add to cart")));

        let calls = browser.calls();
        assert_eq!(
            calls[calls.len() - 3..],
            [
                "(\"act\", {\"ref\":\"r1\",\"action\":\"focus\",\"value\":null})",
                "(\"act\", {\"ref\":\"r1\",\"action\":\"setValue\",\"value\":\"say \\\"hi\\\"\"})",
                "(\"act\", {\"ref\":\"r1\",\"action\":\"text\",\"value\":null})",
            ]
        );
    }

    #[test]
    fn presses_and_keys_pass_their_action_names_to_script() {
        let (snapshotter, browser) = ready();
        let browser = browser.with_actions([(); 6].map(|()| json!({ "ok": true })));

        for action in [
            RefAction::Press,
            RefAction::Click,
            RefAction::Hover,
            RefAction::KeyDown,
            RefAction::Enter,
            RefAction::Submit,
        ] {
            block_on(snapshotter.act_on_ref(&browser, "r1", action)).unwrap();
        }

        let calls = browser.calls();
        assert_eq!(
            calls[calls.len() - 6..],
            ["press", "click", "hover", "keydown", "enter", "submit"].map(|name| format!(
                "(\"act\", {{\"ref\":\"r1\",\"action\":\"{name}\",\"value\":null}})"
            ))
        );
    }

    #[test]
    fn a_field_is_read_from_what_the_page_says() {
        let (snapshotter, browser) = ready();
        let browser = browser.with_actions([
            json!({ "ok": { "line": true, "alone": true, "named": "Name", "buttons": ["Save"] } }),
        ]);

        let field = block_on(snapshotter.enter_field(&browser, "r1"));

        assert_eq!(
            field,
            Ok(EnterField {
                line: true,
                alone: true,
                named: "Name".to_owned(),
                buttons: vec!["Save".to_owned()],
                ..EnterField::default()
            })
        );
    }

    #[test]
    fn select_returns_chosen_labels_or_puts_options_in_the_error() {
        let (snapshotter, browser) = ready();
        let browser = browser.with_actions([
            json!({ "ok": ["3 months"] }),
            json!({ "error": "no option matched", "options": ["Pay in full", "3 months"] }),
            json!({ "error": "ref is a <button>, not a <select>" }),
        ]);
        let wanted = ["3".to_owned()];

        assert_eq!(
            block_on(snapshotter.select_ref(&browser, "r1", &wanted)),
            Ok(vec!["3 months".to_owned()])
        );
        assert_eq!(
            block_on(snapshotter.select_ref(&browser, "r1", &wanted)).unwrap_err(),
            "no option matched — options: Pay in full | 3 months"
        );
        assert_eq!(
            block_on(snapshotter.select_ref(&browser, "r1", &wanted)).unwrap_err(),
            "ref is a <button>, not a <select>"
        );
    }

    #[test]
    fn container_scroll_is_sent_as_120px_wheel_steps() {
        let (snapshotter, browser) = ready();
        let browser = browser.with_actions([
            json!({ "ok": { "canScroll": true, "scrollTop": 0 } }),
            json!({ "ok": { "x": 150, "y": 60, "left": 0, "top": 10, "width": 300, "height": 100 } }),
            json!({ "ok": { "canScroll": true, "scrollTop": 300 } }),
        ]);

        let top = block_on(snapshotter.scroll_ref_by(&browser, "r1", -300.0)).unwrap();

        assert_eq!(top, 300.0);
        let wheel = |dy| Input::Wheel {
            x: 150.0,
            y: 60.0,
            dx: 0.0,
            dy,
        };
        assert_eq!(
            *browser.inputs.lock().unwrap(),
            [wheel(-120.0), wheel(-120.0), wheel(-60.0)]
        );
    }

    #[test]
    fn rejects_non_scrolling_element_and_infinite_distance() {
        let (snapshotter, browser) = ready();
        let browser =
            browser.with_actions([json!({ "ok": { "canScroll": false, "scrollTop": 0 } })]);

        assert_eq!(
            block_on(snapshotter.scroll_ref_by(&browser, "r1", 100.0)).unwrap_err(),
            "element does not scroll vertically"
        );
        assert!(block_on(snapshotter.scroll_ref_by(&browser, "r1", f64::INFINITY)).is_err());
        assert!(browser.inputs.lock().unwrap().is_empty());
    }

    #[test]
    fn a_selector_under_a_dialog_that_fades_out_is_looked_at_again() {
        let covered = json!({ "covered": true, "error": "the element is covered by dialog" });
        let point = json!({ "ok": { "x": 5, "y": 6 } });
        let browser =
            FakeBrowser::default().with_actions([covered.clone(), covered.clone(), point]);
        assert_eq!(block_on(point_for_selector(&browser, "#a")).unwrap().x, 5.0);

        let always = (0..COVERED_LOOKS).map(|_| covered.clone());
        let browser = FakeBrowser::default().with_actions(always);
        let error = block_on(point_for_selector(&browser, "#a")).unwrap_err();
        assert_eq!(error, "the element is covered by dialog");
    }

    #[test]
    fn finds_center_point_by_selector_without_snapshot() {
        let browser = FakeBrowser::default().with_actions([
            json!({ "ok": { "x": 5, "y": 6, "left": 0, "top": 0, "width": 10, "height": 12 } }),
            json!({ "error": "no element matches selector: #missing" }),
        ]);

        let point = block_on(point_for_selector(&browser, "#buy")).unwrap();
        assert_eq!((point.x, point.y), (5.0, 6.0));
        assert_eq!(
            browser.calls()[0],
            "(\"act\", {\"selector\":\"#buy\",\"action\":\"point\",\"value\":null})"
        );
        assert_eq!(
            block_on(point_for_selector(&browser, "#missing")).unwrap_err(),
            "no element matches selector: #missing"
        );
    }

    #[test]
    fn selector_error_with_candidates_comes_back_whole() {
        let listed = "2 elements match selector: text=save. It must match exactly one. \
                      Pick a ref below or narrow the selector.\nr1 button \"Save\"\nno ref link \"Save for later\"";
        let browser = FakeBrowser::default().with_actions([json!({ "error": listed })]);
        assert_eq!(
            block_on(point_for_selector(&browser, "text=save")).unwrap_err(),
            listed
        );
    }

    #[test]
    fn selector_limits_hold_before_the_page_is_asked() {
        let browser = FakeBrowser::default();
        let long = "a".repeat(501);
        assert_eq!(
            block_on(point_for_selector(&browser, &long)).unwrap_err(),
            "the selector is too long (501 characters, at most 500)"
        );
        let oracle = "input[type=password][value^=\"h\"]";
        let outside = rever_tools_api::caller::as_external(async {
            (
                block_on(point_for_selector(&browser, oracle)),
                block_on(selector_secret(&browser, oracle)),
                block_on(focus_selector(&browser, oracle)),
                block_on(focus_selector_secret(&browser, oracle)),
            )
        });
        let (point, secret, focus, focus_secret) = block_on(outside);
        for refused in [
            point.map(|_| ()),
            secret.map(|_| ()),
            focus,
            focus_secret.map(|_| ()),
        ] {
            assert!(refused.unwrap_err().starts_with("Refused: a css selector"));
        }
        assert!(browser.calls().is_empty());
    }

    #[test]
    fn a_page_error_is_cut_before_it_reaches_the_caller() {
        let browser = FakeBrowser::default().with_actions([json!({ "error": "x".repeat(5_000) })]);
        let error = block_on(point_for_selector(&browser, "#a")).unwrap_err();
        assert_eq!(error.chars().count(), 2_000 + "… (cut)".chars().count());
        assert!(error.ends_with("… (cut)"));
    }

    #[test]
    fn focus_by_selector_resolves_it_again_in_the_page() {
        let browser = FakeBrowser::default().with_actions([json!({ "ok": true })]);
        block_on(focus_selector(&browser, "text=Save")).unwrap();
        assert_eq!(
            browser.calls(),
            ["(\"act\", {\"selector\":\"text=Save\",\"action\":\"focus\",\"value\":true})"]
        );
    }

    #[test]
    fn selector_reaches_the_page_as_a_json_literal() {
        let hostile = "text=\"); alert(1); (\" </script>\u{2028}";
        let browser = FakeBrowser::default().with_actions([json!({ "error": "none" })]);
        let _ = block_on(point_for_selector(&browser, hostile));
        let call = &browser.calls()[0];
        let argument = call
            .strip_prefix("(\"act\", ")
            .and_then(|rest| rest.strip_suffix(')'))
            .unwrap();
        // The whole argument is one JSON object whose selector is the string sent.
        let parsed: Value = serde_json::from_str(argument).unwrap();
        assert_eq!(parsed["selector"], hostile);
        assert!(call.contains(&serde_json::to_string(hostile).unwrap()));
    }

    #[test]
    fn insert_text_sends_the_text_as_a_json_literal_and_reads_the_refusal() {
        let text = "안녕 👋\n\"); alert(1); (\"";
        let browser =
            FakeBrowser::default().with_actions([json!({ "ok": "" }), json!({ "ok": "password" })]);
        let insert = Insert {
            text,
            paste: true,
            guard: true,
        };
        assert_eq!(
            block_on(insert_text_selector(&browser, "#q", insert)),
            Ok(None)
        );
        assert_eq!(
            block_on(insert_text_selector(&browser, "#pw", insert)),
            Ok(Some(SecretField::Password))
        );
        let call = &browser.calls()[0];
        let argument = call
            .strip_prefix("(\"act\", ")
            .and_then(|rest| rest.strip_suffix(')'))
            .unwrap();
        let parsed: Value = serde_json::from_str(argument).unwrap();
        assert_eq!(parsed["action"], "insertText");
        assert_eq!(
            parsed["value"],
            json!({ "text": text, "paste": true, "guard": true })
        );
    }

    // --- pure helpers ---

    #[test]
    fn name_is_cut_at_80_utf16_units_with_ellipsis() {
        assert_eq!(quote("Buy \"now\"\n"), "\"Buy \\\"now\\\"\\n\"");
        assert_eq!(quote(&"a".repeat(80)), format!("\"{}\"", "a".repeat(80)));
        assert_eq!(quote(&"a".repeat(81)), format!("\"{}…\"", "a".repeat(80)));
        // 가 is one UTF-16 unit and three bytes: the limit counts units.
        assert_eq!(quote(&"가".repeat(81)), format!("\"{}…\"", "가".repeat(80)));
        // 😀 is two units; 40 of them are exactly 80.
        assert_eq!(quote(&"😀".repeat(40)), format!("\"{}\"", "😀".repeat(40)));
        // Cut through a pair: JSON.stringify prints the lone half as an escape.
        assert_eq!(
            quote(&format!("a{}", "😀".repeat(40))),
            format!("\"a{}\\ud83d…\"", "😀".repeat(39))
        );
    }

    #[test]
    fn stringifies_and_judges_truthiness_like_javascript() {
        assert_eq!(js_string(&json!(2)), "2");
        assert_eq!(js_string(&json!(2.0)), "2");
        assert_eq!(js_string(&json!(2.5)), "2.5");
        assert_eq!(js_string(&json!(true)), "true");
        assert_eq!(js_string(&json!("mixed")), "mixed");
        assert!(truthy(&json!("false")));
        assert!(!truthy(&json!("")));
        assert!(!truthy(&json!(0)));
        assert!(!truthy(&json!(false)));
        assert!(!truthy(&Value::Null));
        assert_eq!(js_trim("\u{feff}\u{a0} name\t\n"), "name");
        assert_eq!(js_trim("\u{85}name"), "\u{85}name");
    }

    #[test]
    fn omits_non_numeric_level_and_false_states() {
        let mut page = Page::new();
        page.el(2, 3, "heading", "Title", [0.0, 0.0, 300.0, 40.0])["properties"] = json!([
            { "name": "level", "value": { "value": "2" } },
            { "name": "checked", "value": { "value": false } },
            { "name": "selected", "value": {} },
            { "name": "expanded", "value": { "value": true } },
            { "name": "focusable", "value": { "value": true } }
        ]);
        page.el(2, 6, "textbox", "Link", [0.0, 110.0, 300.0, 20.0])["properties"] = json!([
            { "name": "readonly", "value": { "value": true } }
        ]);
        page.el(2, 4, "slider", "Volume", [0.0, 50.0, 300.0, 20.0])["value"] =
            json!({ "value": 40 });
        page.el(2, 5, "textbox", "Empty", [0.0, 80.0, 300.0, 20.0])["value"] =
            json!({ "value": "" });

        assert_eq!(
            snap_once(&page).tree,
            lines(&[
                "- RootWebArea \"Test page\"",
                "  - heading \"Title\" expanded=true",
                "  - textbox \"Link\" readonly [ref=r1]",
                "  - slider \"Volume\" value=\"40\" [ref=r2]",
                "  - textbox \"Empty\" [ref=r3]",
            ])
        );
    }

    #[test]
    fn first_text_searches_only_three_levels_down() {
        let scope = |value: Value| -> HashMap<String, AxNode> {
            let nodes: Vec<AxNode> = serde_json::from_value(value).unwrap();
            nodes.into_iter().map(|n| (n.node_id.clone(), n)).collect()
        };
        let text = |id: &str, name: &str| json!({ "nodeId": id, "role": { "value": "StaticText" }, "name": { "value": name } });
        let near = scope(json!([
            { "nodeId": "a", "childIds": ["missing", "blank", "b"] },
            text("blank", "   "),
            { "nodeId": "b", "childIds": ["c"] },
            text("c", " Deep label ")
        ]));
        assert_eq!(first_text(&near["a"], &near, 0), "Deep label");

        // a → b → c → d → e → text: the text sits one level too deep.
        let far = scope(json!([
            { "nodeId": "a", "childIds": ["b"] },
            { "nodeId": "b", "childIds": ["c"] },
            { "nodeId": "c", "childIds": ["d"] },
            { "nodeId": "d", "childIds": ["e"] },
            { "nodeId": "e", "childIds": ["t"] },
            text("t", "Too deep")
        ]));
        assert_eq!(first_text(&far["a"], &far, 0), "");
        assert_eq!(first_text(&far["b"], &far, 0), "Too deep");
    }

    #[test]
    fn counts_filtered_nodes_by_direction_and_keeps_nearest_distance() {
        let mut page = Page::new();
        page.scroll_y = 1000.0;
        page.el(2, 3, "button", "Visible", [0.0, 1100.0, 100.0, 40.0]);
        page.el(2, 4, "button", "Above near", [0.0, 900.0, 100.0, 40.0]);
        page.el(2, 5, "link", "Above far", [0.0, 100.0, 100.0, 40.0]);
        page.el(2, 6, "button", "Below", [0.0, 1824.6, 100.0, 40.0]);
        page.el(2, 7, "button", "Zero", [0.0, 1100.0, 0.0, 0.0]);
        page.el(2, 8, "heading", "Not actionable", [0.0, 100.0, 100.0, 40.0]);
        page.el(2, 9, "button", "Ignored", [0.0, 100.0, 100.0, 40.0])["ignored"] = json!(true);
        let payload: CapturePayload = serde_json::from_value(page.payload()).unwrap();
        let viewport = Viewport {
            x: 0.0,
            y: 1000.0,
            width: 1000.0,
            height: 800.0,
        };
        let layout =
            capture_page_layout(payload.layout.unwrap(), viewport, None, 1.0, false).unwrap();

        let tally = tally_filtered(&payload.nodes, &layout);

        assert_eq!(
            (tally.hidden, tally.below, tally.above, tally.side),
            (1, 1, 2, 0)
        );
        assert!((tally.nearest_below - 24.6).abs() < 1e-9);
        assert_eq!(tally.nearest_above, 60.0);
        assert_eq!(
            describe_offscreen(&tally),
            [
                "- [1 more actionable element(s) below the fold — nearest ~25px down]",
                "- [2 more actionable element(s) above the fold — nearest ~60px up]",
            ]
        );
    }

    // --- snapshot-tally.test.ts ---

    const TALLY_VIEWPORT: Viewport = Viewport {
        x: 0.0,
        y: 0.0,
        width: 1000.0,
        height: 800.0,
    };

    fn lay(y: f64) -> NodeLayout {
        NodeLayout {
            x: 0.0,
            y,
            width: 200.0,
            height: 40.0,
            paint_order: 1.0,
            rendered: true,
            zero_size: false,
            scrollable_by: 0.0,
            in_viewport: false,
            holds_visible: false,
            occluded: false,
            clickable: false,
            node_index: 0,
            can_occlude: false,
        }
    }

    fn page_layout(entries: &[(u64, NodeLayout)]) -> PageLayout {
        PageLayout::from_entries(entries.iter().copied(), TALLY_VIEWPORT)
    }

    fn ax(node_id: &str, backend_id: u64, role: &str, child_ids: &[&str]) -> AxNode {
        AxNode {
            node_id: node_id.to_owned(),
            backend_dom_node_id: Some(backend_id),
            role: Some(AxValue {
                value: Some(json!(role)),
            }),
            child_ids: child_ids.iter().map(|id| (*id).to_owned()).collect(),
            ..AxNode::default()
        }
    }

    /// Minimal actionable AX node.
    fn link(node_id: &str, backend_id: u64) -> AxNode {
        ax(node_id, backend_id, "link", &[])
    }

    /// Non-actionable container — the shape that used to swallow the tally.
    fn container(node_id: &str, backend_id: u64, child_ids: &[&str]) -> AxNode {
        ax(node_id, backend_id, "LayoutTable", child_ids)
    }

    fn explained(t: &FilterTally) -> bool {
        t.hidden > 0 || t.below + t.above + t.side > 0
    }

    #[test]
    fn tallies_all_actionable_elements_under_pruned_container() {
        // The Hacker News shape: one off-screen container holding many off-screen
        // links. The tree walk prunes at the container and never visits the links,
        // so the tally must not depend on traversal.
        let nodes = [
            container("c1", 100, &["l1", "l2", "l3"]),
            link("l1", 1),
            link("l2", 2),
            link("l3", 3),
        ];
        let layout = page_layout(&[
            (
                100,
                NodeLayout {
                    height: 900.0,
                    ..lay(2000.0)
                },
            ),
            (1, lay(2000.0)),
            (2, lay(2100.0)),
            (3, lay(2200.0)),
        ]);

        let t = tally_filtered(&nodes, &layout);

        assert_eq!(t.below, 3);
        assert_eq!(t.nearest_below, 1200.0);
    }

    #[test]
    fn reports_scroll_distance_to_nearest_offscreen_element() {
        let nodes = [link("l1", 1), link("l2", 2)];
        let layout = page_layout(&[(1, lay(3000.0)), (2, lay(900.0))]);

        assert_eq!(tally_filtered(&nodes, &layout).nearest_below, 100.0);
    }

    #[test]
    fn does_not_tally_elements_inside_viewport() {
        let nodes = [link("l1", 1)];
        let visible = NodeLayout {
            in_viewport: true,
            ..lay(100.0)
        };
        let layout = page_layout(&[(1, visible)]);

        let t = tally_filtered(&nodes, &layout);

        assert_eq!(t.below + t.above + t.side, 0);
        assert_eq!(t.hidden, 0);
    }

    #[test]
    fn classifies_hidden_or_covered_elements_as_hidden() {
        let nodes = [link("l1", 1), link("l2", 2)];
        let unrendered = NodeLayout {
            rendered: false,
            ..lay(100.0)
        };
        let covered = NodeLayout {
            occluded: true,
            ..lay(100.0)
        };
        let layout = page_layout(&[(1, unrendered), (2, covered)]);

        assert_eq!(tally_filtered(&nodes, &layout).hidden, 2);
    }

    #[test]
    fn classifies_elements_off_the_top_as_above() {
        let scrolled = PageLayout::from_entries(
            [(1, lay(100.0))],
            Viewport {
                x: 0.0,
                y: 2000.0,
                width: 1000.0,
                height: 800.0,
            },
        );

        let t = tally_filtered(&[link("l1", 1)], &scrolled);

        assert_eq!(t.above, 1);
        assert_eq!(t.nearest_above, 1860.0);
    }

    #[test]
    fn excludes_non_actionable_nodes_from_tally() {
        let nodes = [container("c1", 100, &[])];
        let layout = page_layout(&[(100, lay(3000.0))]);

        let t = tally_filtered(&nodes, &layout);

        assert_eq!(t.below + t.above + t.side + t.hidden, 0);
    }

    #[test]
    fn skips_nodes_without_layout_info() {
        let t = tally_filtered(&[link("l1", 999)], &page_layout(&[(1, lay(3000.0))]));

        assert_eq!(t.below + t.above + t.side + t.hidden, 0);
    }

    #[test]
    fn builds_hint_from_below_count_and_scroll_distance() {
        let hints = describe_offscreen(&FilterTally {
            hidden: 0,
            below: 90,
            above: 0,
            side: 0,
            nearest_below: 1200.0,
            nearest_above: f64::INFINITY,
        });

        assert_eq!(
            hints,
            ["- [90 more actionable element(s) below the fold — nearest ~1200px down]"]
        );
    }

    #[test]
    fn no_hint_when_nothing_is_offscreen() {
        let hints = describe_offscreen(&FilterTally {
            hidden: 3,
            below: 0,
            above: 0,
            side: 0,
            nearest_below: f64::INFINITY,
            nearest_above: f64::INFINITY,
        });

        assert!(hints.is_empty());
    }

    // The overlay case: a full-screen modal legitimately covers every actionable
    // element, so refs hit 0. Falling back to the unfiltered tree there discards
    // a correct result and turns the filter off exactly when it matters most.
    #[test]
    fn valve_must_not_fire_when_tally_explains_0_refs_from_full_occlusion() {
        let nodes = [link("l1", 1), link("l2", 2)];
        let covered = NodeLayout {
            occluded: true,
            ..lay(100.0)
        };
        let layout = page_layout(&[(1, covered), (2, covered)]);

        let t = tally_filtered(&nodes, &layout);

        assert_eq!(t.hidden, 2);
        assert!(explained(&t));
    }

    #[test]
    fn valve_must_fire_on_unexplained_0_count() {
        // No layout entries correlate, so nothing is attributed — the shape a real
        // coordinate mismatch produces.
        let t = tally_filtered(&[link("l1", 999)], &page_layout(&[(1, lay(100.0))]));

        assert!(!explained(&t));
    }

    #[test]
    fn serializes_stats_and_result_in_camel_case() {
        let page = buttons(&[(10, "Add")]);
        let value = serde_json::to_value(snap_once(&page)).unwrap();

        assert_eq!(value["url"], "https://shop.test/");
        let stats = value["stats"].as_object().unwrap();
        let keys: Vec<&str> = stats.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "refs",
                "hidden",
                "offscreen",
                "clickOnlyRefs",
                "clickScanned",
                "clickScanSkipped",
                "clickMatched",
                "fellBackToFull",
                "frames",
                "framesUnreachable",
                "framesEmpty",
                "newRefs"
            ]
        );
    }

    // --- the page script itself ---

    /// Runs `page_script.js` in node or bun against the stub DOM of
    /// `tests/page_script_harness.cjs`. Skipped when neither runtime is installed.
    fn run_harness() -> Option<Value> {
        let dir = env!("CARGO_MANIFEST_DIR");
        let output = ["node", "bun"].iter().find_map(|runtime| {
            std::process::Command::new(runtime)
                .arg(format!("{dir}/tests/page_script_harness.cjs"))
                .arg(format!("{dir}/src/page_script.js"))
                .output()
                .ok()
        });
        let Some(output) = output else {
            eprintln!("skipped: neither node nor bun is installed");
            return None;
        };
        assert!(
            output.status.success(),
            "the page script failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Some(serde_json::from_slice(&output.stdout).unwrap())
    }

    /// The text lines of an outline.
    fn texts(tree: &str) -> Vec<&str> {
        tree.lines()
            .map(|line| line.trim_start_matches([' ', '-']))
            .filter(|line| line.starts_with("text "))
            .collect()
    }

    #[test]
    fn a_scrolled_article_shows_the_text_on_the_screen_and_no_other() {
        let Some(run) = run_harness() else { return };
        // No control is on the screen, so the page is read a second time.
        let article = &run["scrolledArticle"];
        let browser = FakeBrowser::with_captures([article.clone(), article.clone()]);

        let result = snap(&snapshotter(), &browser, false);

        let on_screen: Vec<String> = (40..48)
            .map(|i| format!("text \"Paragraph {i}\""))
            .collect();
        assert_eq!(texts(&result.tree), on_screen, "{}", result.tree);
        assert_eq!(result.stats.offscreen, 1);
    }

    #[test]
    fn builds_same_outline_from_dom_read_by_page_script() {
        let Some(run) = run_harness() else { return };
        // The script's own answer, a JSON string, goes through the same path as in the app.
        let browser = FakeBrowser::with_captures([run["capture"].clone(), run["capture2"].clone()]);
        let snapshotter = snapshotter();

        let result = snap(&snapshotter, &browser, false);

        assert_eq!(
            result.tree,
            lines(&[
                "- RootWebArea \"Shop\"",
                "  - banner",
                "    - heading \"Shop & Co\" level=1",
                "    - navigation \"Main\"",
                "      - link \"Home\" [ref=r1]",
                "  - button \"Buy now\" [ref=r2]",
                "  - LabelText",
                "    - text \"Search\"",
                "  - textbox \"Search\" value=\"shoes\" [ref=r3]",
                "    - text \"shoes\"",
                "  - textbox \"Password\" value=\"••••\" [ref=r4]",
                "    - text \"••••\"",
                // The label that only repeats its checkbox's name is left out.
                "  - checkbox \"Accept terms\" checked=false [ref=r5]",
                "  - combobox \"Size\" value=\"Medium\" [ref=r6]",
                "    - MenuListPopup",
                "      - option \"Small\" [ref=r7]",
                "      - option \"Medium\" selected=true [ref=r8]",
                "  - button \"Sold out\" disabled [ref=r9]",
                "  - clickable \"Card title\" [ref=r10] (click-scan)",
                "    - text \"Card title\"",
                "  - list [ref=r11] [scrollable +300px]",
                "    - listitem level=1",
                "      - ListMarker \"•\"",
                "      - text \"Order 1\"",
                "  - image \"Logo\"",
                "  - button \"Widget action\" [ref=r12]",
                "  - LabelText",
                "    - checkbox \"Send me news\" checked=true [ref=r13]",
                "    - text \"Send me\"",
                "    - link \"news\" [ref=r14]",
                "  - list",
                "    - listitem level=1",
                "      - ListMarker \"4.\"",
                "      - text \"Pay\"",
                "    - listitem level=1",
                "      - ListMarker \"9.\"",
                "      - text \"Ship\"",
                "    - listitem level=1",
                "      - text \"Done\"",
                "  - textbox \"Notes\" value=\"line one\\n\\nline two\" [ref=r15]",
                "    - text \"line one\"",
                "    - text \"line two\"",
                // Found by its contextmenu handler; the bare canvas after it has no line.
                "  - clickable \"Row menu\" [ref=r16] (click-scan)",
                "    - text \"Row menu\"",
                "  - group \"Billing\"",
                "    - Legend",
                "      - text \"Billing\"",
                "    - textbox \"VAT\" disabled [ref=r17]",
                "  - meter value=\"0.6000000238418579\"",
                "  - generic \"Editor\" value=\"Draft\"",
                "    - text \"Draft\"",
                "  - Iframe \"Pay\"",
                "    - RootWebArea \"Pay doc\"",
                "      - button \"Pay now\" [ref=r18]",
                "  - Iframe \"Ads\"",
                "- clickable [ref=r19] (click-scan, not in the a11y tree)",
                "- Iframe (hidden from the a11y tree) \"https://shop.test/pixel\"",
                "  - RootWebArea \"Tracker\"",
                // Cross-origin and under aria-hidden: listed, not entered.
                "- Iframe (hidden from the a11y tree) \"https://ads.test/beacon\"",
                "- [1 more actionable element(s) below the fold — nearest ~4200px down]",
            ])
        );
        assert_eq!(result.url, "https://shop.test/");
        assert_eq!(
            result.stats,
            SnapshotStats {
                refs: 19,
                hidden: 1,
                offscreen: 1,
                click_only_refs: 3,
                click_scanned: 3,
                click_matched: 3,
                frames: 2,
                frames_unreachable: 2,
                frames_empty: 1,
                ..SnapshotStats::default()
            }
        );

        // The script numbers elements once: a second capture reports the same ids,
        // so nothing reads as new.
        assert_eq!(snap(&snapshotter, &browser, false).stats.new_refs, 0);
    }

    #[test]
    fn page_script_marks_a_read_only_field_and_no_other() {
        let Some(run) = run_harness() else { return };
        let page: Value = serde_json::from_str(run["readOnly"].as_str().unwrap()).unwrap();
        let marked = |name: &str| {
            let nodes = page["nodes"].as_array().unwrap();
            let field = nodes
                .iter()
                .find(|node| node["role"]["value"] == "textbox" && node["name"]["value"] == name)
                .unwrap_or_else(|| panic!("no field {name}: {page}"));
            let properties = field["properties"].as_array();
            properties.is_some_and(|properties| {
                properties.contains(&json!({ "name": "readonly", "value": { "value": true } }))
            })
        };
        assert_eq!(
            ["Name", "Link", "Total", "Note"].map(marked),
            [false, true, true, false]
        );
    }

    #[test]
    fn page_script_takes_what_comes_by_key_for_no_other_row() {
        let Some(run) = run_harness() else { return };
        assert_eq!(
            run["byKey"],
            json!({
                "shown": ["Ann", null],
                "typed": ["Anna", "Ann"],
                "fast": ["Annas!", "Ann"],
                "back": ["Annas", "Ann"],
                "other": ["Bobby", "Bob"],
                "script": ["Cid", null],
                "afterScript": ["Cid!", "Cid"],
                "prevented": ["Dora", null],
                "untrusted": ["Dorax", null],
                "composed": ["김한", "김"],
                "late": ["Dor!", "Dor"],
                "pasted": ["123", "1212", null, "Order 1041"],
                "editors": [
                    { "text": "Hello\u{a0}", "first": "Hello" },
                    { "text": "Hello y", "first": "Hello\u{a0}" },
                    null,
                ],
                "secretKept": false,
                "hiddenKept": [true, false, false],
            })
        );
    }

    #[test]
    fn page_script_types_over_no_field_that_is_read_only_or_disabled() {
        let Some(run) = run_harness() else { return };
        let refused = r#"{"error":"the field is read only"}"#;
        assert_eq!(
            run["typedOver"],
            json!([
                [refused, "x", 0],
                [refused, "x", 0],
                [r#"{"ok":true}"#, "new", 2],
            ])
        );
    }

    #[test]
    fn page_script_answers_a_wait_and_an_extraction_with_one_grammar() {
        let Some(run) = run_harness() else { return };
        let presence = |key: &str| -> Value {
            serde_json::from_str(run["presence"][key].as_str().unwrap()).unwrap()
        };
        assert_eq!(presence("one"), json!({ "ok": true }));
        // None or several is "not yet" for a wait, with the candidates; bad css is an error.
        assert_eq!(presence("many")["pending"], json!(true));
        assert!(
            presence("many")["error"]
                .as_str()
                .unwrap()
                .contains("no ref button")
        );
        assert_eq!(presence("none")["pending"], json!(true));
        assert_eq!(
            presence("invalid"),
            json!({ "error": "the selector is not valid css: div >" })
        );
        // An extraction takes every match, through the same grammar and guard.
        let all = &run["selectAll"];
        assert_eq!(all["css"]["count"], json!(6));
        assert_eq!(all["text"], json!({ "count": 3, "firstIsSave": true }));
        assert_eq!(all["ref"], json!({ "count": 1, "firstIsSave": true }));
        assert_eq!(
            all["invalid"]["error"],
            json!("the selector is not valid css: div >")
        );
        assert!(
            all["guarded"]["error"]
                .as_str()
                .unwrap()
                .starts_with("Refused: on this page")
        );
        // A part of an address is refused only where an address carries a credential,
        // in a shadow root or a template too; a page cursor is not one.
        let url = &run["urlGuard"];
        assert_eq!(url["plain"], json!({ "count": 9 }));
        assert_eq!(url["otherPlain"], json!("ok"));
        assert_eq!(url["odata"], json!("ok"));
        assert!(
            url["otherSrcset"]
                .as_str()
                .is_some_and(|error| error.contains("part of the srcset attribute")),
            "{}",
            url["otherSrcset"]
        );
        for case in [
            "query", "session", "jwt", "step", "userinfo", "shadow", "template",
        ] {
            let error = url[case]["error"].as_str().unwrap_or_default();
            assert!(
                error.starts_with("Refused: on this page a selector from outside Rever may not test part of the href attribute"),
                "{case}: {}",
                url[case]
            );
        }
    }

    #[test]
    fn page_script_refinds_element_by_ref_and_acts_on_it() {
        let Some(run) = run_harness() else { return };
        let reply =
            |name: &str| -> Value { serde_json::from_str(run[name].as_str().unwrap()).unwrap() };

        assert_eq!(reply("setRefs"), json!(6));
        // The button sits at (20,100) 100x40 in a 1000x800 viewport: no scroll needed.
        assert_eq!(
            reply("point"),
            json!({ "ok": { "x": 70, "y": 120, "left": 20, "top": 100, "width": 100, "height": 40 } })
        );
        assert_eq!(run["scrolledVisible"], json!(false));
        // Inside the frame at (0,600) with a 2px border: the frame's origin is added back.
        assert_eq!(
            reply("framePoint"),
            json!({ "ok": { "x": 62, "y": 632, "left": 12, "top": 612, "width": 100, "height": 40 } })
        );
        assert_eq!(run["scrolledInFrame"], json!(false));
        // A box below the fold is scrolled to before it is measured.
        assert_eq!(run["scrolledOffscreen"], json!(true));
        assert_eq!(reply("offscreenPoint")["ok"]["scrolled"], json!(true));
        assert_eq!(reply("focus"), json!({ "ok": true }));
        assert_eq!(run["focused"], json!("INPUT"));
        assert_eq!(reply("setValue"), json!({ "ok": true }));
        assert_eq!(run["typedField"], json!(["boots", "shoes"]));
        assert_eq!(run["changedField"], json!(["hats", null]));
        assert_eq!(run["valueAfter"], json!("boots"));
        assert_eq!(run["events"], json!(["input", "change"]));
        assert_eq!(reply("text"), json!({ "ok": "boots" }));
        assert_eq!(reply("buttonText"), json!({ "ok": "Buy now" }));
        assert_eq!(
            reply("setValueOnButton"),
            json!({ "error": "ref is a <button>, not a text field" })
        );
        assert_eq!(reply("select"), json!({ "ok": ["Small"] }));
        assert_eq!(run["selectedAfter"], json!([true, false]));
        assert_eq!(
            reply("selectMissing"),
            json!({ "error": "no option matched", "options": ["Small", "Medium"] })
        );
        assert_eq!(
            reply("selectOnButton"),
            json!({ "error": "ref is a <button>, not a <select>" })
        );
        assert_eq!(
            reply("scrollState"),
            json!({ "ok": { "canScroll": true, "scrollTop": 0 } })
        );
        assert_eq!(
            reply("unknownRef"),
            json!({ "error": "ref \"r99\" is no longer on the page — call browser_snapshot again" })
        );
        assert_eq!(
            reply("selectorPoint"),
            json!({ "ok": { "x": 70, "y": 120, "left": 20, "top": 100, "width": 100, "height": 40 } })
        );
        assert_eq!(
            reply("selectorMissing"),
            json!({ "error": "no element matches selector: #missing", "pending": true })
        );
        assert_eq!(
            reply("selectorInvalid"),
            json!({ "error": "the selector is not valid css: div >" })
        );
        assert_eq!(
            reply("detached"),
            json!({ "error": "ref \"r1\" is no longer on the page — call browser_snapshot again" })
        );
        assert_eq!(
            reply("unknownAction"),
            json!({ "error": "unknown action: dance" })
        );
        // 다른 출처 프레임은 번호로 기억하고, 그 문서가 시작하는 자리를 잰다.
        assert_eq!(run["crossFrames"], run["crossFrameIds"]);
        assert_eq!(run["crossFrameKept"], json!(true));
        assert_eq!(
            reply("frameOrigin"),
            json!({ "ok": { "x": 420, "y": 600 } })
        );
        assert_eq!(
            reply("frameOriginMissing"),
            json!({ "error": "the frame is no longer on the page — call browser_snapshot again" })
        );
        // The capture is not kept once the refs are registered.
        assert_eq!(run["lastDropped"], json!(true));
        assert_eq!(run["globalHidden"], json!(true));
    }

    /// A press lands on the element of its ref and keys go to it, or an error says why not.
    #[test]
    fn page_script_presses_and_types_only_where_the_ref_is() {
        let Some(run) = run_harness() else { return };
        let refs = &run["refs"];
        let said =
            |reply: &Value| -> Value { serde_json::from_str(reply.as_str().unwrap()).unwrap() };
        let error = |reply: &Value| said(reply)["error"].as_str().unwrap_or("none").to_owned();

        assert_eq!(said(&refs["own"]), json!({ "ok": "kept" }));
        for stale in ["older", "unnumbered"] {
            let error = error(&refs[stale]);
            assert!(
                error.contains("from another tab or an older snapshot"),
                "{error}"
            );
        }

        // Between the two parts of the link stands other text: the first part is pressed.
        let link = said(&refs["point"]["link"])["ok"].clone();
        assert_eq!((&link["x"], &link["y"]), (&json!(350), &json!(20)));
        for covered in ["fixed", "sticky", "entry"] {
            let error = error(&refs["point"][covered]);
            assert!(
                error.starts_with("the element is covered by"),
                "{covered}: {error}"
            );
        }
        for part_of_it in ["placeholder", "label"] {
            assert_eq!(error(&refs["point"][part_of_it]), "none", "{part_of_it}");
        }
        assert_eq!(error(&refs["marked"]), "none");

        const NO_FOCUS: &str = "the element did not take the focus, so no key was sent";
        const NO_TEXT: &str = "the element is an input of the type checkbox, not a text field";
        for (into, wanted, focus) in [
            ("field", "none", "field"),
            ("plain", NO_FOCUS, "field"),
            // The input in it has the focus and keeps it.
            ("wrapper", "none", "other"),
            // The press opened a field.
            ("opener", "none", "placeholder"),
            ("openerKeepsAway", "none", "opener"),
            ("cell", "none", "placeholder"),
            ("other", "none", "digits"),
            ("locked", "the field is read only", "locked"),
            ("tick", NO_TEXT, "no press"),
        ] {
            let keys = &refs["keys"][into];
            assert_eq!(
                (error(&keys[0]).as_str(), &keys[1]),
                (wanted, &json!(focus)),
                "{into}"
            );
        }
        assert_eq!(error(&refs["key"]), NO_FOCUS);

        const NOT_TAKEN: &str =
            "the field did not take the text. It may hold only numbers or fewer characters.";
        let texts = [
            (NO_TEXT, "on"),
            (NOT_TAKEN, "7"),
            ("none", "12"),
            (NOT_TAKEN, "5"),
            ("none", "8"),
        ];
        for (given, (wanted, value)) in refs["text"].as_array().unwrap().iter().zip(texts) {
            assert_eq!(
                (error(&given[0]).as_str(), &given[1]),
                (wanted, &json!(value))
            );
        }

        // The page itself throws letters away.
        let digits = &refs["text"][5];
        assert!(error(&digits[0]).starts_with("the field is empty after the text"));
        assert_eq!(digits[1], json!(""));

        let scenes = &run["scenes"];
        let covered = "the element is covered by generic";
        for (scene, wanted) in [
            ("entry", covered),
            ("mask", covered),
            ("banner", covered),
            ("shut", "the element is out of sight in the box around it"),
            (
                "option",
                "a press does not reach the option of a closed select",
            ),
        ] {
            let error = error(&scenes[scene]);
            assert!(error.starts_with(wanted), "{scene}: {error}");
        }
        // Beside the badge and the other button, after a scroll of the list, and on the label
        // but not on the link in it. Never on a button in the element, but through what nobody
        // sees and on what a component draws for a hidden field.
        for (scene, x, y) in [
            ("noted", 310, 40),
            ("middle", 110, 20),
            ("upload", 60, 20),
            ("editor", 60, 13),
            ("slotted", 60, 20),
            ("badge", 60, 20),
            ("preview", 60, 35),
            ("below", 110, 65),
            ("toggle", 125, 16),
        ] {
            let at = said(&scenes[scene])["ok"].clone();
            assert_eq!((&at["x"], &at["y"]), (&json!(x), &json!(y)), "{scene}");
        }

        // Each with what is selected after it and how many events the page got.
        let picks = [
            ("no option matched", [false, true], 0),
            ("none", [true, false], 2),
            ("the select is disabled", [false, true], 0),
        ];
        for (given, (wanted, selected, events)) in
            refs["select"].as_array().unwrap().iter().zip(picks)
        {
            assert_eq!(error(&given[0]), wanted);
            assert_eq!(
                (&given[1], &given[2]),
                (&json!(selected), &json!(events)),
                "{wanted}"
            );
        }
    }

    /// A combobox takes the keys for its list and for the option it marks, not for another
    /// one. A key for a row that can have the focus does not stay in the field in it.
    #[test]
    fn page_script_sends_a_key_for_a_list_to_the_field_that_marks_it() {
        let Some(run) = run_harness() else { return };
        const NO_FOCUS: &str = "the element did not take the focus, so no key was sent";
        for (element, wanted, focus) in [
            ("list", None, "combo"),
            ("listOfMarked", None, "combo"),
            ("marked", None, "combo"),
            ("other", Some(NO_FOCUS), "combo"),
            ("unmarked", Some(NO_FOCUS), "combo"),
            ("panel", Some(NO_FOCUS), "combo"),
            ("row", None, "row"),
            ("plainRow", None, "combo"),
        ] {
            let given = &run["keysFor"][element];
            let reply: Value = serde_json::from_str(given[0].as_str().unwrap()).unwrap();
            assert_eq!(
                (reply["error"].as_str(), given[1].as_str()),
                (wanted, Some(focus)),
                "{element}"
            );
        }
    }

    /// The form around an editor is its form. What the page made of the text of an agent is
    /// no text of the user, and another text in its place is one.
    #[test]
    fn page_script_tells_whose_text_a_field_holds_and_which_form_is_sent() {
        let Some(run) = run_harness() else { return };
        for (field, form, theirs) in [
            ("editorInForm", true, true),
            ("editorAlone", false, true),
            ("atOnce", false, false),
            ("later", false, false),
            ("another", false, true),
            ("signs", false, true),
            ("korean", false, true),
            ("user", false, true),
            ("userLast", false, true),
            ("userFirst", false, false),
            ("hidden", false, false),
            ("hiddenUser", false, true),
        ] {
            let reply: Value = serde_json::from_str(run["facts"][field].as_str().unwrap()).unwrap();
            assert_eq!(
                (&reply["ok"]["form"], &reply["ok"]["theirs"]),
                (&json!(form), &json!(theirs)),
                "{field}"
            );
        }
        let kept = json!([{ "text": null, "first": "" }, false]);
        assert_eq!(run["keptOfHidden"], kept);
        // What the user wrote was there before the agent, and what the agent wrote was not.
        for (field, filled) in [("user", true), ("userFirst", true), ("userLast", false)] {
            let reply: Value = serde_json::from_str(run["facts"][field].as_str().unwrap()).unwrap();
            assert_eq!(reply["ok"]["filled"], filled, "{field}");
        }
    }

    /// The fields an outside agent may not type into or read, and the element the
    /// keys go to: followed into shadow roots and same-origin frames, and handed
    /// back as `frame` at a frame of another origin.
    #[test]
    fn page_script_names_secret_fields_and_the_focus_behind_wrappers() {
        let Some(run) = run_harness() else { return };
        let kind = |case: &str| {
            let reply: Value =
                serde_json::from_str(run["focusSecret"][case].as_str().unwrap()).unwrap();
            reply["ok"].as_str().unwrap().to_owned()
        };
        for (case, expected) in [
            ("none", ""),
            ("text", ""),
            ("wrapper", ""),
            ("password", "password"),
            ("newPassword", "password"),
            ("currentPassword", "password"),
            ("otp", "otp"),
            ("card", "card"),
            ("cardCode", "card"),
            ("username", ""),
            ("shadow", "password"),
            ("sameOriginFrame", "otp"),
            ("otherOriginFrame", "frame"),
        ] {
            assert_eq!(kind(case), expected, "{case}");
        }
        assert_eq!(run["focusLeafIsTheFrame"], json!(true));
        let reply =
            |key: &str| -> Value { serde_json::from_str(run[key].as_str().unwrap()).unwrap() };
        assert_eq!(reply("secretOfSearch"), json!({ "ok": "" }));
        assert_eq!(reply("secretOfPassword"), json!({ "ok": "password" }));
        assert_eq!(run["otpInPlainCapture"], json!(true));
        assert_eq!(run["otpInMaskedCapture"], json!(false));
        assert_eq!(run["otpMaskedAsDots"], json!(true));
    }

    /// Every selector form, the exactly-one rule and its candidate list, and what a
    /// selector can never learn: a typed value.
    #[test]
    fn page_script_resolves_one_selector_grammar() {
        let Some(run) = run_harness() else { return };
        let grammar = &run["grammar"];
        let reply =
            |key: &str| -> Value { serde_json::from_str(grammar[key].as_str().unwrap()).unwrap() };
        let at = |key: &str| -> (f64, f64) {
            let ok = &reply(key)["ok"];
            (ok["left"].as_f64().unwrap(), ok["top"].as_f64().unwrap())
        };
        let error = |key: &str| -> String { reply(key)["error"].as_str().unwrap().to_owned() };

        // Refs, with or without @.
        assert_eq!(at("ref"), (0., 0.));
        assert_eq!(at("atRef"), (0., 30.));
        assert!(error("staleRef").starts_with("ref \"r77\" is not on the page."));

        // text=: unquoted is a substring in any case, quoted is the exact text.
        assert_eq!(
            error("textMany"),
            "3 elements match selector: text=save. It must match exactly one. \
             Pick a ref below or narrow the selector.\n\
             r1 button \"Save\"\nr2 button \"Save draft\"\nno ref link \"Save for later\""
        );
        assert_eq!(at("textExact"), (0., 0.));
        assert_eq!(
            error("textExactCase"),
            "no element matches selector: text=\"save\"\nClose matches:\n\
             r1 button \"Save\"\nr2 button \"Save draft\"\nno ref link \"Save for later\""
        );
        // Text in a span names its button; whitespace is normalized.
        assert_eq!(at("textInSpan"), (200., 0.));
        assert_eq!(at("textSpaces"), (200., 30.));
        assert_eq!(at("textSubmit"), (200., 60.));
        assert_eq!(at("textLabel"), (400., 0.));
        // What is typed in a field is never matched, a password least of all.
        assert_eq!(
            error("textTyped"),
            "no element matches selector: text=me@mail"
        );
        assert_eq!(
            error("textPassword"),
            "no element matches selector: text=hunter2"
        );
        assert_eq!(
            error("textHidden"),
            "no element matches selector: text=Archive"
        );
        assert_eq!(error("textEmpty"), "text= needs some text");

        // role=, by the role the outline prints and the accessible name.
        assert_eq!(at("roleName"), (0., 0.));
        assert_eq!(at("roleNameLoose"), (0., 60.));
        let fields = error("roleFields");
        assert!(fields.ends_with("no ref textbox \"Email\"\nno ref textbox \"Password\""));
        assert!(!fields.contains("me@mail") && !fields.contains("hunter2"));
        assert!(error("roleMiss").ends_with("no ref button \"Send\"\nand 8 more"));
        assert!(error("roleBad").starts_with("role selector not understood"));
        // A selector that lands on a password field is still seen to be one.
        assert_eq!(reply("roleSecret"), json!({ "ok": "password" }));

        // CSS reaches into open shadow roots, with or without css=.
        assert_eq!(at("cssShadow"), (400., 60.));
        assert_eq!(at("bareShadow"), (400., 60.));
        assert!(error("cssMany").ends_with("no ref button \"Item 4\"\nand 1 more"));
        assert_eq!(error("cssInvalid"), "the selector is not valid css: div >");
        // The engine does not parse :has() yet: the error says what to use instead.
        assert!(error("cssHas").ends_with(
            "The browser does not support :has() yet. Use xpath with a predicate such as xpath=//li[a], or role= or text="
        ));
        assert_eq!(
            error("cssHidden"),
            "no element matches selector: #archive (1 hidden)"
        );
        assert_eq!(at("xpath"), (0., 60.));
        assert_eq!(
            error("xpathInvalid"),
            "the selector is not valid xpath: xpath=(("
        );

        // Sent the way snapshot.rs sends it, quotes and </script> are only text.
        assert_eq!(at("injected"), (400., 90.));
        assert!(error("breakout").starts_with("no element matches selector:"));
        assert_eq!(grammar["pwned"], json!("undefined"));
        assert_eq!(run["grammarPicked"], json!(true));
        for (form, picked) in run["grammarPickedBy"].as_object().unwrap() {
            assert_eq!(picked, &json!(true), "{form}");
        }
        assert_eq!(run["grammarPickedKept"], json!(true));

        let guard = &run["guard"];
        let said =
            |key: &str| -> Value { serde_json::from_str(guard[key].as_str().unwrap()).unwrap() };
        let fails = |key: &str| -> String { said(key)["error"].as_str().unwrap().to_owned() };
        // An unclosed role filter is linear now, and an over-long selector stops at once.
        assert!(guard["unclosedMs"].as_u64().unwrap() < 200);
        assert!(fails("unclosed").starts_with("role selector not understood"));
        assert_eq!(
            fails("overLong"),
            "the selector is too long (5017 characters, at most 500)"
        );
        // Errors repeat only the start of a selector.
        assert!(fails("echo").chars().count() < 120);
        // A ref key the page planted is not printed.
        let hostile = fails("hostileRef");
        assert!(
            !hostile.contains("SYSTEM") && hostile.contains("\nno ref link \"Save for later\"")
        );
        // A button under a banner is refused; under its own label it is fine.
        assert_eq!(
            fails("covered"),
            "the element is covered by dialog \"Cookies\" at its centre. \
             Close that first or pick another element."
        );
        assert_eq!(run["coveredLeftPicked"], json!(true));
        assert_eq!(said("focusSecretBySelector"), json!({ "ok": "password" }));
        assert_eq!(run["focusedBySelector"], json!(true));
        assert_eq!(said("focusSecretOrdinary"), json!({ "ok": "" }));
        assert!(said("coverIsLabel")["ok"].is_object());
        // Transparent and empty boxes do not count as shown.
        assert_eq!(said("decoy")["ok"]["top"], json!(560));
        assert_eq!(
            fails("zero"),
            "no element matches selector: text=Zero (1 hidden)"
        );
        // Closed shadow roots and frames are out of reach.
        assert_eq!(
            fails("closedCss"),
            "no element matches selector: css=.inside-closed"
        );
        assert_eq!(
            fails("closedText"),
            "no element matches selector: text=Private"
        );
        assert_eq!(
            fails("frameText"),
            "no element matches selector: text=In frame"
        );
        assert_eq!(fails("frameCss"), "no element matches selector: #inframe");
        // A name is cut between characters, never inside an emoji.
        let surrogate = fails("surrogate");
        assert!(surrogate.contains(&format!("\"{}\u{1F600}…\"", "A".repeat(39))));
        // Past 20,000 elements a search stops.
        for key in ["hugeText", "hugeRole"] {
            assert_eq!(
                fails(key),
                "the page is too big to search (over 20,000 elements). Use a ref from browser_snapshot."
            );
        }
    }

    #[test]
    fn page_script_guards_attributes_a_secret_field_carries() {
        let Some(run) = run_harness() else { return };
        let guard = &run["attrGuard"];
        let said =
            |key: &str| -> Value { serde_json::from_str(guard[key].as_str().unwrap()).unwrap() };
        let refused = |attribute: &str| {
            json!({ "error": format!(
                "Refused: on this page a selector from outside Rever may not test the {attribute} \
                 attribute, because a password, one-time code or card field carries it. Use text=, \
                 role= or a ref."
            ) })
        };
        // On the field, on the field's value, around it and in an open shadow root:
        // refused whatever the selector guesses, matched or not.
        assert_eq!(said("mirrored"), refused("data-value"));
        assert_eq!(said("valueOnSecretPage"), refused("value"));
        assert_eq!(said("aroundTheField"), refused("data-mirror"));
        // By name: an empty attribute is refused too, so a value never decides.
        assert_eq!(said("emptyOnTheField"), refused("data-echo"));
        assert_eq!(said("inShadow"), refused("data-value"));
        // Other elements, and pages with no secret field, keep their attribute selectors.
        for key in ["otherElement", "noGuard", "noSecretField"] {
            assert!(said(key)["ok"].is_object(), "{key}");
        }

        let typing = &run["typing"];
        let said =
            |key: &str| -> Value { serde_json::from_str(typing[key].as_str().unwrap()).unwrap() };
        assert!(said("oddName")["ok"].is_object());
        // A placeholder over a field stops a click but not typing; a dialog stops both.
        assert!(said("placeholderForTyping")["ok"].is_object());
        assert!(
            said("placeholderForClick")["error"]
                .as_str()
                .unwrap()
                .starts_with("the element is covered by generic")
        );
        assert!(
            said("modalForTyping")["error"]
                .as_str()
                .unwrap()
                .starts_with("the element is covered by dialog \"Promo\"")
        );
        // Typing does not press through a sticky header or a banner over the field.
        // Nor through a small piece of a header over flat markup, or a label of
        // another control. The field's own label is part of it.
        assert!(said("ownLabelForTyping")["ok"].is_object());
        for key in [
            "headerForTyping",
            "bannerForTyping",
            "flatHeaderForTyping",
            "otherLabelForTyping",
        ] {
            let error = said(key)["error"].as_str().unwrap().to_owned();
            assert!(error.starts_with("the element is covered by"), "{key}");
        }
    }

    /// The fields of a form hide what every element has: with one called `children` the form
    /// gives that field for `form.children`. It is read and used as with other names.
    #[test]
    fn page_script_reads_a_form_whose_fields_have_the_names_of_what_elements_have() {
        let Some(run) = run_harness() else { return };
        let [plain, hiding] = ["plain", "hiding"].map(|names| &run["hidingForm"][names]);
        let line = |node: usize| &plain["outline"][node];
        assert_eq!(line(3), &json!(["form", "Order", 0]));
        assert_eq!(line(5), &json!(["textbox", "Field 1", 0]));
        assert_eq!(plain["sent"], 1);
        assert_eq!(plain["submit"], json!({ "ok": true }).to_string());
        for (part, said) in plain.as_object().unwrap() {
            assert_eq!(&hiding[part], said, "{part}");
        }
        assert_eq!(plain.as_object().unwrap().len(), 12);
    }

    #[test]
    fn page_script_reads_the_row_of_a_ref_alone() {
        let Some(run) = run_harness() else { return };
        let look = &run["look"];
        // Each node: its role and name, whether it has a time of its own, and that it is now.
        let said = |role: &str, name: &str| json!([role, name, false, false]);
        assert_eq!(
            look["row"],
            json!([
                said("RootWebArea", "Files"),
                said("listitem", ""),
                said("StaticText", "report.pdf"),
                ["time", "", true, false],
                said("StaticText", "2 h ago"),
                ["time", "", true, true],
                said("StaticText", "3 s ago"),
                said("time", ""),
                said("StaticText", "10:30"),
                said("button", "Cancel"),
                said("StaticText", "Cancel"),
            ])
        );
        assert_eq!(look["button"].as_array().unwrap().len(), 3);
        assert_eq!(look["other"]["error"], "the element is in another row");
        // From the document it is what the outline reads, and the refs stay.
        assert_eq!((&look["page"], &look["kept"]), (&json!(true), &json!(true)));
    }

    #[test]
    fn page_script_commits_text_in_one_step_and_refuses_secret_fields() {
        let Some(run) = run_harness() else { return };
        let insert = &run["insert"];
        let said =
            |key: &str| -> Value { serde_json::from_str(insert[key].as_str().unwrap()).unwrap() };
        let done = json!({ "ok": "" });
        // Korean and an emoji go in whole: one beforeinput and one input, no keys.
        assert_eq!(said("korean"), done);
        assert_eq!(insert["koreanValue"], "안녕하세요 👋");
        // The last one when the next text went into another field.
        assert_eq!(
            insert["koreanEvents"],
            json!(["beforeinput", "input", "change"])
        );
        // New lines stay new lines, at the caret.
        assert_eq!(said("lines"), done);
        assert_eq!(insert["linesValue"], "Hi one\ntwo\nthree");
        assert_eq!(said("editor"), done);
        assert_eq!(insert["editorText"], "Start 한글next");
        assert_eq!(insert["editorBreaks"], 1);
        // A rich editor that takes beforeinput itself gets the whole text once.
        assert_eq!(said("rich"), done);
        assert_eq!(insert["richTook"], "insertText:줄 하나");
        assert_eq!(insert["richKids"], 0);
        // Secret fields are refused by ref, by selector, and when the page moves the
        // focus to one; the answer is the kind, never the value.
        for (key, kind) in [
            ("passwordByRef", "password"),
            ("passwordBySelector", "password"),
            ("passwordByRole", "password"),
            ("otp", "otp"),
            ("card", "card"),
            ("movedToPassword", "password"),
        ] {
            assert_eq!(said(key), json!({ "ok": kind }), "{key}");
        }
        assert_eq!(insert["passwordAfterRefusals"], "hunter2");
        assert_eq!(insert["moverValue"], "");
        // The app's own agent may fill a password field.
        assert_eq!(said("passwordForTheApp"), done);
        assert_eq!(insert["passwordValueForTheApp"], "hunter2!");
        // A paste event carries the text; a page that takes it keeps the field as is.
        assert_eq!(said("pasteTaken"), done);
        assert_eq!(insert["pasteGot"], "붙여넣기 ✂️");
        assert_eq!(insert["pasteValue"], "");
        assert_eq!(said("pasteDefault"), done);
        assert_eq!(insert["pasteDefaultValue"], "abc");
        assert_eq!(
            insert["pasteDefaultEvents"],
            json!(["paste", "beforeinput", "input"])
        );
        assert_eq!(
            said("notEditable")["error"],
            "the element is a <button>, not a text field or editor"
        );
        assert_eq!(insert["clipboardTouched"], false);
        // A field the page turns into a password field in its paste or beforeinput
        // handler gets nothing.
        assert_eq!(said("flipInBeforeinput"), json!({ "ok": "password" }));
        assert_eq!(said("flipInPaste"), json!({ "ok": "password" }));
        assert_eq!(insert["flipValues"], json!(["", ""]));
        // A number field that cannot hold the text keeps its value and says so.
        assert_eq!(
            said("number")["error"],
            "the field did not take the text. It may hold only numbers or fewer characters."
        );
        assert_eq!(insert["numberValue"], "7");
        // A paste into an editor carries the text in dataTransfer, with data null.
        assert_eq!(said("editorPaste"), done);
        assert_eq!(insert["editorPasteText"], "pasted");
        assert_eq!(
            insert["editorPasteSeen"],
            json!({ "data": null, "carried": "pasted" })
        );
        // A placeholder over the field is part of it; a dialog over the page is not.
        assert_eq!(said("placeholderCover"), done);
        assert_eq!(insert["pickValue"], "Seoul");
        assert_eq!(
            said("modalCover")["error"],
            "the element is covered by dialog \"Sign up\". Close that first or pick another element."
        );
        assert_eq!(insert["underValue"], "");
    }
}
