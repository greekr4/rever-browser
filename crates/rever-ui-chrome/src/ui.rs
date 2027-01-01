//! Pieces the chrome widgets share: the styles.css tokens the kit's theme does not
//! carry yet and the `title` tooltip.

use std::rc::Rc;

use gpui::{
    AnyView, App, BoxShadow, Context, Div, ElementId, Hsla, Rgba, SharedString, Stateful, Window,
    div, point, prelude::*, px, rgb,
};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::theme::{Theme, ThemeMode};

/// The theme and language a view renders with.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Look {
    pub theme_mode: ThemeMode,
    pub lang: Lang,
}

/// Read on every render, as `useT()` and the theme attribute are in the React app, so a
/// language or theme switch shows without the host pushing it into each view.
pub type LookFn = Rc<dyn Fn(&App) -> Look>;

/// The kit's theme plus the styles.css tokens it lacks.
#[derive(Clone, Copy)]
pub(crate) struct Tokens {
    pub theme: Theme,
    pub surface: Rgba,
}

impl Tokens {
    pub fn resolve(mode: ThemeMode, window: &Window) -> Self {
        let theme = Theme::resolve(mode, window.appearance());
        // The kit decides light or dark; this only asks which one it picked.
        if theme.bg == Theme::dark().bg {
            Self {
                theme,
                surface: rgb(0x1a1a1a),
            }
        } else {
            Self {
                theme,
                surface: rgb(0xffffff),
            }
        }
    }
}

/// `box-shadow: 0 <y>px <blur>px <color>`.
pub(crate) fn shadow(y: f32, blur: f32, color: Rgba) -> BoxShadow {
    BoxShadow {
        color: Hsla::from(color),
        offset: point(px(0.0), px(y)),
        blur_radius: px(blur),
        spread_radius: px(0.0),
        inset: false,
    }
}

/// Text at `size` with the line height a browser gives the system font at
/// `line-height: normal` (size + 2 for 9–13px); GPUI's own default is much taller.
pub(crate) fn text(size: f32) -> Div {
    div().text_size(px(size)).line_height(px(size + 2.0))
}

/// A div with an id. The view tests find it by that id; elsewhere this is `div().id(id)`.
pub(crate) fn clickable(id: impl Into<ElementId>) -> Stateful<Div> {
    let id = id.into();
    let selector = id.clone();
    div().id(id).debug_selector(move || selector.to_string())
}

struct Tooltip {
    text: SharedString,
    tokens: Tokens,
}

impl Render for Tooltip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        text(11.0)
            .max_w(px(360.0))
            .px(px(8.0))
            .py(px(4.0))
            .rounded(px(4.0))
            .border_1()
            .border_color(self.tokens.theme.border_2)
            .bg(self.tokens.theme.surface_3)
            .text_color(self.tokens.theme.text)
            .font_family(".SystemUIFont")
            .child(self.text.clone())
    }
}

/// The HTML `title` attribute: GPUI has no native tooltip, so this is a small box of its own.
pub(crate) fn tooltip(
    text: impl Into<SharedString>,
    tokens: &Tokens,
) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let (text, tokens) = (text.into(), *tokens);
    move |_, cx| {
        let text = text.clone();
        cx.new(|_| Tooltip { text, tokens }).into()
    }
}

/// What the view tests share: a look, and where things are in the window.
#[cfg(test)]
pub(crate) mod testing {
    use std::rc::Rc;

    use gpui::{Pixels, Point, VisualTestContext};
    use rever_ui_kit::i18n::Lang;
    use rever_ui_kit::theme::ThemeMode;

    use super::{Look, LookFn};

    pub fn look() -> LookFn {
        Rc::new(|_| Look {
            theme_mode: ThemeMode::Light,
            lang: Lang::En,
        })
    }

    /// Where an element was painted in the last frame.
    pub fn center(selector: &'static str, cx: &mut VisualTestContext) -> Point<Pixels> {
        cx.debug_bounds(selector)
            .unwrap_or_else(|| panic!("{selector} is not on screen"))
            .center()
    }
}
