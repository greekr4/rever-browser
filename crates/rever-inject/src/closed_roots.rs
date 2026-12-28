//! The shadow roots that the components of a page keep to themselves, for the tabs of a scan.

/// Runs before the first script of a page. The snapshot and the page scripts of the browser tools
/// find the roots in `window.__reverRoots`, and the events that the page listens to in
/// `window.__reverHears`.
pub const CLOSED_ROOTS: &str = include_str!("closed_roots.js");
