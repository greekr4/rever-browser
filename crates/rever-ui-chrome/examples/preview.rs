//! Opens this crate's views alone with fixture data. See rever_ui_kit::preview.
//!
//! A page pane with the find bar open. The line above it names the last thing the bar
//! asked the host for.

use std::cell::RefCell;
use std::rc::Rc;

use gpui::{App, Context, Entity, Window, div, prelude::*, px};
use rever_ui_chrome::find_in_page::{FindBar, FindHost, FindOptions, FindResult};
use rever_ui_chrome::ui::{Look, LookFn};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::theme::{Theme, ThemeMode};

const WIDTH: f32 = 1000.0;
const HEIGHT: f32 = 680.0;

type Say = Rc<dyn Fn(String, &mut App)>;

/// Stands in for the tab handles: every page can be searched, and says so.
struct FakeFind(Say);

impl FindHost for FakeFind {
    fn has_page(&self, _: &str, _: &App) -> bool {
        true
    }

    fn find_in_page(&self, tab_id: &str, query: &str, options: Option<FindOptions>, cx: &mut App) {
        (self.0)(format!("findInPage({tab_id}, {query:?}, {options:?})"), cx);
    }

    fn stop_find_in_page(&self, tab_id: &str, cx: &mut App) {
        (self.0)(format!("stopFindInPage({tab_id})"), cx);
    }
}

struct Preview {
    look: Look,
    last: Rc<RefCell<String>>,
    find: Entity<FindBar>,
}

impl Preview {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let look = Look {
            theme_mode: ThemeMode::from_env(),
            lang: Lang::detect(),
        };
        let look_fn: LookFn = Rc::new(move |_| look);
        let last = Rc::new(RefCell::new(String::from("(nothing yet)")));
        let say: Say = {
            let (last, preview) = (last.clone(), cx.entity_id());
            Rc::new(move |text: String, cx: &mut App| {
                *last.borrow_mut() = text;
                cx.notify(preview);
            })
        };

        let find = cx.new(|cx| FindBar::new(Rc::new(FakeFind(say)), look_fn, cx));
        find.update(cx, |find, cx| {
            find.set_active_tab(Some("t1".into()), cx);
            find.open(window, cx);
            find.set_query("rever", cx);
            find.found_in_page(
                "t1",
                FindResult {
                    active: 2,
                    total: 5,
                },
                cx,
            );
        });
        Self { look, last, find }
    }
}

impl Render for Preview {
    fn render(&mut self, window: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::resolve(self.look.theme_mode, window.appearance());
        let toolbar = div()
            .h(px(46.0))
            .flex_none()
            .px(px(16.0))
            .flex()
            .items_center()
            .bg(theme.chrome_toolbar)
            .text_color(theme.text_dim)
            .child(format!("last: {}", self.last.borrow()));

        let page = div()
            .flex_1()
            .min_h_0()
            .relative()
            .p(px(16.0))
            .bg(theme.viewport_bg)
            .child("Page")
            .child(self.find.clone());
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme.bg)
            .text_color(theme.text)
            .text_size(px(13.0))
            .font_family(".SystemUIFont")
            .child(toolbar)
            .child(page)
    }
}

fn main() {
    rever_ui_kit::preview::run(WIDTH, HEIGHT, |window, cx| {
        cx.new(|cx| Preview::new(window, cx))
    });
}
