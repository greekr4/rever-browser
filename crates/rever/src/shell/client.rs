//! The Client page: the shelf over the whole page area, the way a tab shows a page.
//! The "+" menu's Client row and the palette open it; its close button, picking a tab
//! or going to an address bring the page back.

use gpui::{AnyElement, ClickEvent, Context, FontWeight, div, prelude::*, px};
use rever_ui_kit::theme::Theme;

use super::icon;
use crate::app::Browser;

/// The height of the bar over the Client page.
const HEADER_HEIGHT: f32 = 30.0;

impl Browser {
    /// `page`, with the Client page drawn over it while that is open. The page keeps
    /// its area either way, so opening and closing never lays the web page out again.
    pub(super) fn under_client_page(
        &self,
        page: AnyElement,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        if !self.client_open {
            return page;
        }
        let hover = theme.chrome_hover;
        let header = div()
            .h(px(HEADER_HEIGHT))
            .flex_none()
            .px(px(10.0))
            .flex()
            .items_center()
            .gap(px(6.0))
            .bg(theme.chrome_toolbar)
            .border_b_1()
            .border_color(theme.border)
            .child(icon("client", 13.0, theme.text_2))
            .child(
                div()
                    .flex_1()
                    .text_size(px(12.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.lang.t("panel.client")),
            )
            .child(
                div()
                    .id("client-close")
                    .px(px(6.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .text_color(theme.text_dim)
                    .cursor_pointer()
                    .hover(move |style| style.bg(hover))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.close_client(cx)))
                    .child("✕"),
            );
        div()
            .flex_1()
            .min_h_0()
            .relative()
            .flex()
            .flex_col()
            .child(page)
            .child(
                div()
                    .id("client-page")
                    .absolute()
                    .top_0()
                    .bottom_0()
                    .left_0()
                    .right_0()
                    .flex()
                    .flex_col()
                    .bg(theme.bg)
                    // Clicks and the wheel stay off the page beneath.
                    .occlude()
                    .child(header)
                    .child(div().flex_1().min_h_0().child(self.views.client.clone())),
            )
            .into_any_element()
    }
}
