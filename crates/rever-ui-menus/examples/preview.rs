//! Opens this crate's views alone with fixture data. See rever_ui_kit::preview.
//!
//! The toolbar holds the ⋮ menu, open. Page notices keep arriving, so a capture shows them
//! at almost any moment. The line at the top of the page area names the last thing a widget
//! asked the host to do.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use gpui::{App, Context, Entity, Window, div, prelude::*, px};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::theme::{Theme, ThemeMode};
use rever_ui_menus::app_menu::{AppMenu, AppMenuItem, AppMenuProps};
use rever_ui_menus::page_event_toast::{Download, PageEvent, PageEventToast};
use rever_ui_menus::ui::{Look, LookFn};

const WIDTH: f32 = 1000.0;
const HEIGHT: f32 = 640.0;
const TOOLBAR: f32 = 46.0;

fn notices() -> Vec<PageEvent> {
    let download = |id, filename: &str, state: &str| PageEvent::Download {
        download: Download {
            id,
            filename: filename.into(),
            state: state.into(),
            save_path: format!("/Users/me/Downloads/Rever/{filename}"),
        },
    };
    vec![
        download(1, "pushed-out-by-the-limit.txt", "completed"),
        download(2, "traffic-export.har", "completed"),
        download(3, "bundle.min.js", "interrupted"),
        PageEvent::Dialog {
            dialog_type: "confirm".into(),
            message: "Are you sure you want to leave this page? Changes you made may not be saved, and the upload in progress will be cancelled.".into(),
            accept: true,
        },
    ]
}

struct Preview {
    look: Rc<Cell<Look>>,
    last: Rc<RefCell<String>>,
    menu: Entity<AppMenu>,
    notices: Entity<PageEventToast>,
}

impl Preview {
    fn new(cx: &mut Context<Self>) -> Self {
        let look = Rc::new(Cell::new(Look {
            theme_mode: ThemeMode::from_env(),
            lang: Lang::detect(),
        }));
        let look_fn: LookFn = {
            let look = look.clone();
            Rc::new(move |_| look.get())
        };
        let last = Rc::new(RefCell::new(String::from("(nothing yet)")));
        // Every fake host action lands here.
        let say = {
            let (last, preview) = (last.clone(), cx.entity_id());
            move |text: String, cx: &mut App| {
                *last.borrow_mut() = text;
                cx.notify(preview);
            }
        };

        let menu = cx.new(|cx| {
            let (look, say) = (look.clone(), say.clone());
            let mut menu = AppMenu::new(
                move |_| {
                    let now = look.get();
                    let t = |key| now.lang.t(key);
                    let report = |what: &'static str| {
                        let say = say.clone();
                        move |_: &mut Window, cx: &mut App| say(format!("menu: {what}"), cx)
                    };
                    let (cycle_theme, switch_lang) = (look.clone(), look.clone());
                    AppMenuProps {
                        title: t("menu.title").into(),
                        footer: Some("Rever Browser v0.9.0".into()),
                        items: vec![
                            AppMenuItem::new(t("menu.theme"), move |_, _| {
                                let now = cycle_theme.get();
                                cycle_theme.set(Look {
                                    theme_mode: match now.theme_mode {
                                        ThemeMode::Light => ThemeMode::Dark,
                                        ThemeMode::Dark => ThemeMode::System,
                                        ThemeMode::System => ThemeMode::Light,
                                    },
                                    ..now
                                });
                            })
                            .hint(t(match now.theme_mode {
                                ThemeMode::Light => "menu.theme.light",
                                ThemeMode::Dark => "menu.theme.dark",
                                ThemeMode::System => "menu.theme.system",
                            })),
                            AppMenuItem::new(t("menu.pageTheme"), report("page theme"))
                                .hint(t("menu.pageTheme.auto"))
                                .title("https://example.com — Auto → Light → Dark"),
                            AppMenuItem::new(t("lang.label"), move |_, _| {
                                let now = switch_lang.get();
                                switch_lang.set(Look {
                                    lang: match now.lang {
                                        Lang::En => Lang::Ko,
                                        Lang::Ko => Lang::En,
                                    },
                                    ..now
                                });
                            })
                            .hint(match now.lang {
                                Lang::En => "English",
                                Lang::Ko => "한국어",
                            }),
                            AppMenuItem::new(t("menu.notifications"), report("notifications"))
                                .hint(t("menu.on")),
                            AppMenuItem::new(t("menu.viewport"), report("viewport"))
                                .hint(t("toolbar.viewport.desktop"))
                                .sep(),
                            AppMenuItem::new(t("menu.viewSource"), report("view source"))
                                .title(t("toolbar.viewSource"))
                                .disabled(true)
                                .sep(),
                        ],
                    }
                },
                look_fn.clone(),
            );
            menu.set_open(true, cx);
            menu
        });

        let notices_view = cx.new(|_| {
            let say = say.clone();
            PageEventToast::new(
                move |id, _, cx| say(format!("reveal download {id}"), cx),
                look_fn.clone(),
            )
        });

        // Four at once (one more than fits), then one more every 1.7 seconds.
        let notices_loop = notices_view.clone();
        cx.spawn(async move |_, cx| {
            let all = notices();
            let mut next = 0;
            let mut push = |count: usize, cx: &mut gpui::AsyncApp| {
                for _ in 0..count {
                    let Some(event) = all.get(next % all.len()).cloned() else {
                        return;
                    };
                    next += 1;
                    notices_loop.update(cx, |toast, cx| toast.page_event(event, cx));
                }
            };
            push(4, cx);
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(1700))
                    .await;
                push(1, cx);
            }
        })
        .detach();

        Self {
            look,
            last,
            menu,
            notices: notices_view,
        }
    }
}

impl Render for Preview {
    fn render(&mut self, window: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let look = self.look.get();
        let theme = Theme::resolve(look.theme_mode, window.appearance());
        let label = |text: &'static str| {
            div()
                .px(px(6.0))
                .text_size(px(11.0))
                .text_color(theme.text_dim)
                .child(text)
        };

        let toolbar = div()
            .h(px(TOOLBAR))
            .px(px(8.0))
            .flex()
            .flex_none()
            .items_center()
            .gap(px(2.0))
            .bg(theme.chrome_toolbar)
            .border_b_1()
            .border_color(theme.border)
            .child(div().flex_1())
            .child(label("AppMenu"))
            .child(self.menu.clone());

        let page = div().flex_1().min_h_0().relative().child(
            div()
                .p(px(12.0))
                .text_size(px(12.0))
                .text_color(theme.text_dim)
                .child(format!("last host call — {}", self.last.borrow())),
        );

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
            .child(self.notices.clone())
    }
}

fn main() {
    rever_ui_kit::preview::run(WIDTH, HEIGHT, |_, cx| cx.new(Preview::new));
}
