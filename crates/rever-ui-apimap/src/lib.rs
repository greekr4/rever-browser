//! The API map panel
//!
//! [`api_map_panel::ApiMapPanel`] draws the captured XHR/Fetch endpoints of one site as
//! a tree ([`tree_layout`]) or as a flow from host to status ([`flow_layout`]). The host
//! hands it the capture store, calls `refresh` when traffic arrives, and subscribes to
//! [`api_map_panel::ApiMapEvent`].

pub mod api_map_panel;
pub mod flow_layout;
pub mod tree_layout;
