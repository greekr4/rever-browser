//! Browser chrome widgets: the find bar
//!
//! Each view takes what the React component got from props, stores or `window.rev`
//! as closures or a trait object, and reports what the user did as GPUI events.

pub mod find_in_page;
pub mod ui;
