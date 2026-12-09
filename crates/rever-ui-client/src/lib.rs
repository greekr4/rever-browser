//! The Client shelf panel
//!
//! The host makes one [`store::ClientStore`] entity and one `RepeaterStore` for the
//! shelf's editor, keeps both across a change of language or theme, and hands them to
//! [`client_panel::ClientPanel`] with the capture store and a
//! [`client_panel::ClientHost`], the native transport. It calls `refresh` when traffic
//! arrives: the store takes the new XHR and fetch calls in and writes the sites that
//! changed through [`shelf_files::ShelfFiles`].

pub mod client_panel;
pub mod shelf_files;
pub mod store;
mod x_scrollbar;

pub use client_panel::{ClientHost, ClientPanel};
pub use shelf_files::ShelfFiles;
pub use store::ClientStore;
