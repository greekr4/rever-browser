//! Page snapshots with element refs, frames and layout, for the browser tools.
//!
//! A library: no tools are registered here. [`snapshot::Snapshotter`] takes the
//! outline through a `Browser` and resolves its refs; `layout` and `frames` hold
//! the pure parts it is built from.

pub mod frames;
pub mod layout;
mod meaning;
mod selector;

pub use selector::STATIC_ATTRIBUTES as NEVER_MIRRORED_ATTRIBUTES;
pub use selector::check as check_selector;
pub use selector::within_time as within_selector_time;
pub mod snapshot;
