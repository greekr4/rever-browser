//! The Client tab's page: the shelf where a page tab shows its web page. The "+" menu's
//! Client row and the palette open the tab; it is picked and closed like any other.

use gpui::{AnyElement, div, prelude::*};
use rever_ui_kit::theme::Theme;

use crate::app::Browser;

impl Browser {
    /// What the page area holds while the Client tab is shown.
    pub(super) fn client_page(&self, theme: &Theme) -> AnyElement {
        div()
            .id("client-page")
            .flex_1()
            .min_h_0()
            .w_full()
            .bg(theme.bg)
            .child(self.views.client.clone())
            .into_any_element()
    }
}
