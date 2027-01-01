//! Port of `src/renderer/src/components/PageEventToast.tsx` — bottom-right notices for
//! things a page did off-screen: a finished download (with a way to find the file) and
//! a dialog the app answered for the agent. The host calls
//! [`PageEventToast::page_event`] where the React component listened to
//! `window.rev.onPageEvent`.

use std::rc::Rc;
use std::time::Duration;

use gpui::{
    Anchor, Animation, AnimationExt, App, Context, Window, anchored, deferred, div, point,
    prelude::*, px, rgba,
};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::platform::SECONDARY;
use serde::{Deserialize, Serialize};

use crate::ui::{LookFn, Tokens, Z_TOAST, css_ease, fill, shadow, text};

pub const SHOW_MS: u64 = 6000;
pub const MAX_VISIBLE: usize = 3;
/// `animation: page-event-in 0.2s ease`
const ENTER_MS: u64 = 200;
/// The dialog message is cut to this many UTF-16 units, the unit of a JavaScript string.
const MESSAGE_LIMIT: usize = 80;
/// The widest notice.
const WIDEST: f32 = 420.0;
/// A page narrower than this has no room for a notice.
const PAGE_ROOM: f32 = 300.0;
/// Where the head of the chat ends, from the top of the window.
const CHAT_HEAD: f32 = 124.0;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Download {
    pub id: i64,
    pub filename: String,
    pub state: String,
    pub save_path: String,
}

/// Things a page did that the user should hear about (downloads, auto-answered dialogs).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum PageEvent {
    Download {
        download: Download,
    },
    Dialog {
        #[serde(rename = "type")]
        dialog_type: String,
        message: String,
        accept: bool,
    },
    /// An agent imported the user's cookies for these sites from another browser.
    CookiesImported {
        browser: String,
        domains: Vec<String>,
        count: u64,
    },
    /// A file of the user could not be read. The app started without what is in it, and
    /// the file is kept under this name.
    Unreadable {
        what: UserFile,
        file: String,
    },
    /// The saved scope, or a part of it, could not be read.
    ScopeUnread,
    /// What the user changed could not be written to the disk.
    NotSaved {
        error: String,
    },
    /// The window of this profile did not open. Without an error it is open already.
    WindowNotOpened {
        name: String,
        error: Option<String>,
    },
    /// The control server did not start, so an agent in this window has no tool. Without an
    /// error another program answers for this data folder.
    NoTools {
        error: Option<String>,
    },
    /// Nor did it start because other users of the computer can open the data folder.
    FolderOpen {
        folder: String,
    },
}

/// What a file in the app's data folder holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserFile {
    /// Tabs, spaces, bookmarks, history, chats and settings: they share one file.
    Settings,
    Workflows,
    Profiles,
    Logins,
    /// The sites the user proved to own.
    Hosts,
    /// What the Client tab keeps of one site.
    Requests,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub key: u64,
    pub event: PageEvent,
}

/// The visible notices, oldest first. Kept apart from the view so it can be tested
/// without a window.
#[derive(Default, Debug)]
pub struct PageEventQueue {
    seq: u64,
    items: Vec<Item>,
}

impl PageEventQueue {
    pub fn items(&self) -> &[Item] {
        &self.items
    }

    /// Add a notice, dropping the oldest one beyond [`MAX_VISIBLE`] that does not stay. The
    /// returned key is what [`Self::expire`] takes [`SHOW_MS`] later.
    pub fn push(&mut self, event: PageEvent) -> u64 {
        self.seq += 1;
        if self.items.len() == MAX_VISIBLE {
            let oldest = self.items.iter().position(|item| !stays(&item.event));
            self.items.remove(oldest.unwrap_or(0));
        }
        self.items.push(Item {
            key: self.seq,
            event,
        });
        self.seq
    }

    /// Remove the notice with `key`; false when it was already pushed out.
    pub fn expire(&mut self, key: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|item| item.key != key);
        self.items.len() != before
    }
}

/// `message.length > 80 ? message.slice(0, 80) + '…' : message`, counting UTF-16 units
/// as JavaScript does. A character that straddles the limit is dropped whole, where
/// `slice` would leave half a surrogate pair.
pub fn clip_message(message: &str) -> String {
    if message.encode_utf16().count() <= MESSAGE_LIMIT {
        return message.to_owned();
    }
    let mut units = 0;
    let mut clipped: String = message
        .chars()
        .take_while(|c| {
            units += c.len_utf16();
            units <= MESSAGE_LIMIT
        })
        .collect();
    clipped.push('…');
    clipped
}

/// The text of a notice, and the id of the download its "Show in folder" button
/// reveals (finished downloads only).
pub fn toast_content(lang: Lang, event: &PageEvent) -> (String, Option<i64>) {
    match event {
        PageEvent::Download { download } if download.state == "completed" => (
            fill(lang.t("toast.downloaded"), &[("name", &download.filename)]),
            Some(download.id),
        ),
        PageEvent::Download { download } => (
            fill(
                lang.t("toast.downloadFailed"),
                &[("name", &download.filename)],
            ),
            None,
        ),
        PageEvent::Dialog {
            dialog_type,
            message,
            accept,
        } => (
            fill(
                lang.t("toast.dialogAnswered"),
                &[
                    ("type", dialog_type),
                    (
                        "answer",
                        lang.t(if *accept {
                            "common.ok"
                        } else {
                            "common.cancel"
                        }),
                    ),
                    ("message", &clip_message(message)),
                ],
            ),
            None,
        ),
        PageEvent::CookiesImported {
            browser,
            domains,
            count,
        } => (
            fill(
                lang.t("toast.cookiesImported"),
                &[
                    ("count", &count.to_string()),
                    ("browser", browser),
                    ("domains", &domains.join(lang.t("toast.listAnd"))),
                ],
            ),
            None,
        ),
        PageEvent::Unreadable { what, file } => {
            let key = match what {
                UserFile::Settings => "toast.unreadableSettings",
                UserFile::Workflows => "toast.unreadableWorkflows",
                UserFile::Profiles => "toast.unreadableProfiles",
                UserFile::Logins => "toast.unreadableLogins",
                UserFile::Hosts => "toast.unreadableHosts",
                UserFile::Requests => "toast.unreadableRequests",
            };
            (fill(lang.t(key), &[("file", file)]), None)
        }
        PageEvent::ScopeUnread => (fill(lang.t("scope.lost"), &[("key", SECONDARY)]), None),
        PageEvent::WindowNotOpened { name, error: None } => {
            (fill(lang.t("toast.windowOpen"), &[("name", name)]), None)
        }
        PageEvent::WindowNotOpened {
            name,
            error: Some(error),
        } => (
            fill(
                lang.t("toast.windowNotOpened"),
                &[("name", name), ("error", error)],
            ),
            None,
        ),
        PageEvent::NotSaved { error } => {
            (fill(lang.t("toast.notSaved"), &[("error", error)]), None)
        }
        PageEvent::NoTools { error: None } => (lang.t("toast.toolsTaken").to_owned(), None),
        PageEvent::NoTools { error: Some(error) } => {
            (fill(lang.t("toast.noTools"), &[("error", error)]), None)
        }
        PageEvent::FolderOpen { folder } => (
            fill(lang.t("toast.folderOpen"), &[("folder", folder)]),
            None,
        ),
    }
}

/// The owner has to read that others can open the logins: this notice waits for its button.
fn stays(event: &PageEvent) -> bool {
    matches!(event, PageEvent::FolderOpen { .. })
}

/// Shows a finished download in the file manager, by its id.
type Reveal = Rc<dyn Fn(i64, &mut Window, &mut App)>;

pub struct PageEventToast {
    queue: PageEventQueue,
    /// `window.rev.downloads.reveal(id)`
    reveal: Reveal,
    look: LookFn,
    /// The width of the chat at the right of the window.
    chat: f32,
}

impl PageEventToast {
    pub fn new(reveal: impl Fn(i64, &mut Window, &mut App) + 'static, look: LookFn) -> Self {
        Self {
            queue: PageEventQueue::default(),
            reveal: Rc::new(reveal),
            look,
            chat: 0.0,
        }
    }

    /// The window draws its chat this wide: the notices stay beside it, off its send button.
    pub fn beside_chat(&mut self, width: f32) {
        self.chat = width;
    }

    pub fn page_event(&mut self, event: PageEvent, cx: &mut Context<Self>) {
        let stays = stays(&event);
        let key = self.queue.push(event);
        cx.notify();
        if stays {
            return;
        }
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(SHOW_MS))
                .await;
            let _ = this.update(cx, |this, cx| {
                if this.queue.expire(key) {
                    cx.notify();
                }
            });
        })
        .detach();
    }
}

impl Render for PageEventToast {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Out of the host's layout flow: the stack places itself in the window.
        let root = div().absolute();
        if self.queue.items().is_empty() {
            return root;
        }
        let look = (self.look)(cx);
        let tokens = Tokens::resolve(look.theme_mode, window);
        let theme = tokens.theme;
        let viewport = window.viewport_size();
        let page = viewport.width - px(self.chat);
        // A chat that leaves the page no room has its field at the bottom: there the notices
        // are under its head.
        let (anchor, at, room) = if page < px(PAGE_ROOM) {
            let at = point(viewport.width - px(16.0), px(CHAT_HEAD));
            (Anchor::TopRight, at, viewport.width)
        } else {
            let at = point(page - px(16.0), viewport.height - px(44.0));
            (Anchor::BottomRight, at, page)
        };
        let widest = px(WIDEST).min(room - px(32.0));

        let toasts = self.queue.items().iter().map(|item| {
            let (message, reveal_id) = toast_content(look.lang, &item.event);
            let reveal = self.reveal.clone();
            let hover = theme.border_2;
            // A plain `button`, with the size `.page-event-toast button` gives it.
            let button = || {
                div()
                    .flex_none()
                    .px(px(8.0))
                    .py(px(2.0))
                    .rounded(px(4.0))
                    .bg(theme.surface_3)
                    .text_size(px(11.0))
                    .line_height(px(16.0))
                    .cursor_pointer()
                    .hover(move |style| style.bg(hover))
            };
            // `.page-event-toast`
            let key = item.key;
            text(12.0)
                .debug_selector(move || format!("page-event-toast-{key}"))
                // The stack's `max-width`; a box placed in the window has no parent
                // width to wrap against, so each notice carries the limit itself.
                .max_w(widest)
                .flex()
                .items_center()
                .gap(px(10.0))
                .px(px(12.0))
                .py(px(7.0))
                .bg(theme.bg_bar)
                .border_1()
                .border_color(theme.border)
                .rounded(px(8.0))
                .shadow(vec![shadow(6.0, 24.0, rgba(0x0000004d))])
                .text_color(theme.text)
                .child(div().min_w_0().child(message))
                .when_some(reveal_id, |toast, id| {
                    toast.child(
                        button()
                            .id(("page-event-reveal", key))
                            .debug_selector(move || format!("page-event-reveal-{key}"))
                            .on_click(move |_, window, cx| reveal(id, window, cx))
                            .child(look.lang.t("toast.showInFolder")),
                    )
                })
                .when(stays(&item.event), |toast| {
                    toast.child(
                        button()
                            .id(("page-event-close", key))
                            .debug_selector(move || format!("page-event-close-{key}"))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.queue.expire(key);
                                cx.notify();
                            }))
                            .child(look.lang.t("common.close")),
                    )
                })
                .with_animation(
                    ("page-event-toast", item.key),
                    Animation::new(Duration::from_millis(ENTER_MS)).with_easing(css_ease),
                    // `page-event-in`: fade in while rising 6px into place.
                    |toast, progress| toast.opacity(progress).top(px(6.0 * (1.0 - progress))),
                )
        });

        // `.page-event-stack`
        let stack = div()
            .flex()
            .flex_col()
            .items_end()
            .gap(px(6.0))
            .children(toasts);

        root.child(
            deferred(anchored().anchor(anchor).position(at).child(stack)).with_priority(Z_TOAST),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn download(id: i64, state: &str) -> PageEvent {
        PageEvent::Download {
            download: Download {
                id,
                filename: "report.pdf".into(),
                state: state.into(),
                save_path: "/Users/me/Downloads/Rever/report.pdf".into(),
            },
        }
    }

    fn dialog(message: &str, accept: bool) -> PageEvent {
        PageEvent::Dialog {
            dialog_type: "confirm".into(),
            message: message.into(),
            accept,
        }
    }

    #[test]
    fn shows_at_most_three_notices() {
        let mut queue = PageEventQueue::default();
        let keys: Vec<u64> = (0..5)
            .map(|id| queue.push(download(id, "completed")))
            .collect();
        assert_eq!(keys, vec![1, 2, 3, 4, 5]);
        assert_eq!(queue.items().len(), MAX_VISIBLE);
        // The oldest are dropped; the newest is last.
        assert_eq!(
            queue
                .items()
                .iter()
                .map(|item| item.key)
                .collect::<Vec<_>>(),
            vec![3, 4, 5]
        );
    }

    #[test]
    fn removes_only_expired_notice() {
        let mut queue = PageEventQueue::default();
        let first = queue.push(download(1, "completed"));
        let second = queue.push(dialog("Leave?", true));
        assert!(queue.expire(first));
        assert_eq!(queue.items().len(), 1);
        assert_eq!(queue.items()[0].key, second);
        assert_eq!(queue.items()[0].event, dialog("Leave?", true));
    }

    #[test]
    fn expiry_of_already_evicted_notice_removes_nothing() {
        let mut queue = PageEventQueue::default();
        let first = queue.push(download(1, "completed"));
        for id in 2..=4 {
            queue.push(download(id, "completed"));
        }
        assert!(!queue.expire(first));
        assert_eq!(queue.items().len(), 3);
        assert!(!queue.expire(999));
    }

    #[test]
    fn keys_are_not_reused_after_removal() {
        let mut queue = PageEventQueue::default();
        let first = queue.push(download(1, "completed"));
        queue.expire(first);
        assert_eq!(queue.push(download(2, "completed")), first + 1);
    }

    #[test]
    fn finished_download_gives_filename_and_open_folder_button() {
        assert_eq!(
            toast_content(Lang::En, &download(7, "completed")),
            ("Downloaded report.pdf".to_owned(), Some(7))
        );
        assert_eq!(
            toast_content(Lang::Ko, &download(7, "completed")),
            ("report.pdf 다운로드 완료".to_owned(), Some(7))
        );
    }

    #[test]
    fn a_download_that_is_not_there_has_no_button_and_says_what_to_do() {
        assert_eq!(
            toast_content(Lang::En, &download(7, "interrupted")),
            (
                "report.pdf was not saved. Check the connection and the free disk space, then try again.".to_owned(),
                None
            )
        );
        assert_eq!(
            toast_content(Lang::Ko, &download(7, "interrupted")),
            (
                "report.pdf 파일을 저장하지 못했습니다. 연결과 디스크 여유 공간을 확인하고 다시 받아 보세요.".to_owned(),
                None
            )
        );
    }

    #[test]
    fn cookie_import_notice_names_the_sites_and_the_count() {
        let event = PageEvent::CookiesImported {
            browser: "Chrome".into(),
            domains: vec!["naver.com".into(), "daum.net".into()],
            count: 14,
        };
        assert_eq!(
            toast_content(Lang::En, &event),
            (
                "An agent imported 14 cookies from Chrome for naver.com and daum.net".to_owned(),
                None
            )
        );
        assert_eq!(
            toast_content(Lang::Ko, &event).0,
            "에이전트가 Chrome에서 naver.com 및 daum.net 쿠키 14개를 가져왔습니다"
        );
    }

    #[test]
    fn the_notice_of_an_unread_scope_says_what_is_held_and_where_to_save_it_again() {
        for (lang, words) in [
            (
                Lang::En,
                ["agents and scans send nothing", "under Scope (KEY+K)"],
            ),
            (Lang::Ko, ["아무것도 보내지 않습니다", "Scope(KEY+K)에서"]),
        ] {
            let (said, button) = toast_content(lang, &PageEvent::ScopeUnread);
            let said_all = words
                .iter()
                .all(|word| said.contains(&word.replace("KEY", SECONDARY)));
            assert!(said_all, "{said}");
            assert_eq!(button, None);
        }
    }

    #[test]
    fn unreadable_file_notice_says_what_is_missing_and_where_the_old_file_is() {
        let file = "x.json.broken-1";
        for (what, en, ko) in [
            (UserFile::Settings, "tabs and settings", "탭과 설정"),
            (UserFile::Workflows, "workflows", "워크플로"),
            (UserFile::Profiles, "profiles", "프로필"),
            (UserFile::Logins, "logins", "로그인"),
            (UserFile::Hosts, "verified sites", "소유를 확인한 사이트"),
            (UserFile::Requests, "requests", "요청"),
        ] {
            let event = PageEvent::Unreadable {
                what,
                file: file.into(),
            };
            for (lang, word) in [(Lang::En, en), (Lang::Ko, ko)] {
                let (said, button) = toast_content(lang, &event);
                assert!(said.contains(word) && said.contains(file), "{said}");
                assert_eq!(button, None);
            }
        }
        let event = PageEvent::NotSaved {
            error: "No space left on device".into(),
        };
        assert_eq!(
            toast_content(Lang::En, &event).0,
            "Your changes could not be saved: No space left on device"
        );
        let event = PageEvent::NoTools {
            error: Some("no socket".into()),
        };
        assert_eq!(
            toast_content(Lang::En, &event).0,
            "The agent has no tools in this window: no socket"
        );
        assert_eq!(
            toast_content(Lang::Ko, &PageEvent::NoTools { error: None }).0,
            "이 창에서는 에이전트가 도구를 쓸 수 없습니다. 다른 프로그램이 같은 데이터 폴더를 쓰고 있습니다"
        );
        let open = PageEvent::FolderOpen {
            folder: r"D:\data".into(),
        };
        assert_eq!(
            toast_content(Lang::En, &open).0,
            r"Other users of this computer can open D:\data and your logins in it. The agent gets its tools in a folder that only you can open"
        );
    }

    #[test]
    fn dialog_notice_holds_type_answer_and_message() {
        assert_eq!(
            toast_content(Lang::En, &dialog("Leave site?", true)).0,
            "Page confirm answered OK for the agent: Leave site?"
        );
        assert_eq!(
            toast_content(Lang::En, &dialog("Leave site?", false)),
            (
                "Page confirm answered Cancel for the agent: Leave site?".to_owned(),
                None
            )
        );
        assert_eq!(
            toast_content(Lang::Ko, &dialog("Leave site?", true)).0,
            "에이전트 대신 페이지 confirm에 확인 응답: Leave site?"
        );
    }

    #[test]
    fn message_kept_up_to_80_chars_and_cut_with_ellipsis_from_81() {
        let exactly = "a".repeat(80);
        assert_eq!(clip_message(&exactly), exactly);
        assert_eq!(clip_message(&"a".repeat(81)), format!("{exactly}…"));
        assert_eq!(clip_message(""), "");
    }

    #[test]
    fn length_counts_utf16_units() {
        // Hangul is one UTF-16 unit but three UTF-8 bytes: 80 of them are not cut.
        let hangul = "가".repeat(80);
        assert_eq!(clip_message(&hangul), hangul);
        // An emoji is two units: 40 fit exactly, the 41st makes it too long.
        let emoji = "😀".repeat(40);
        assert_eq!(clip_message(&emoji), emoji);
        assert_eq!(clip_message(&"😀".repeat(41)), format!("{emoji}…"));
    }

    #[test]
    fn char_across_boundary_leaves_no_half() {
        // 79 units, then an emoji covering units 80 and 81.
        let message = format!("{}😀b", "a".repeat(79));
        assert_eq!(clip_message(&message), format!("{}…", "a".repeat(79)));
    }

    #[test]
    fn event_reads_and_writes_json_exactly_as_main_process_sends() {
        let json = r#"{"kind":"download","download":{"id":3,"filename":"a.zip","state":"completed","savePath":"/tmp/a.zip"}}"#;
        let event: PageEvent = serde_json::from_str(json).unwrap();
        assert_eq!(
            event,
            PageEvent::Download {
                download: Download {
                    id: 3,
                    filename: "a.zip".into(),
                    state: "completed".into(),
                    save_path: "/tmp/a.zip".into()
                }
            }
        );
        assert_eq!(serde_json::to_string(&event).unwrap(), json);

        let json = r#"{"kind":"dialog","type":"alert","message":"hi","accept":true}"#;
        let event: PageEvent = serde_json::from_str(json).unwrap();
        assert_eq!(
            event,
            PageEvent::Dialog {
                dialog_type: "alert".into(),
                message: "hi".into(),
                accept: true
            }
        );
        assert_eq!(serde_json::to_string(&event).unwrap(), json);
    }

    #[test]
    fn download_event_parses_with_rest_of_record_fields_attached() {
        // downloads.ts sends the whole record (`{ ...rec }`), not only the four fields
        // the notice uses.
        let json = r#"{"kind":"download","download":{"id":12,"url":"https://example.com/a.zip","filename":"a.zip","mime":"application/zip","totalBytes":2048,"receivedBytes":2048,"state":"interrupted","savePath":"","startedAt":1760000000000,"endedAt":1760000001500}}"#;
        let event: PageEvent = serde_json::from_str(json).unwrap();
        assert_eq!(
            toast_content(Lang::En, &event),
            (
                "a.zip was not saved. Check the connection and the free disk space, then try again.".to_owned(),
                None
            )
        );
    }

    #[test]
    fn dollar_signs_in_filename_and_message_expand_like_typescript() {
        // `t()` fills with `replaceAll`, which reads `$$` as one `$` and `$&` as the
        // placeholder it is replacing.
        let event = PageEvent::Download {
            download: Download {
                id: 1,
                filename: "cost$$.pdf".into(),
                state: "completed".into(),
                save_path: String::new(),
            },
        };
        assert_eq!(toast_content(Lang::En, &event).0, "Downloaded cost$.pdf");
        assert_eq!(
            toast_content(Lang::En, &dialog("Pay $$5 & $&?", false)).0,
            "Page confirm answered Cancel for the agent: Pay $5 & {message}?"
        );
    }

    #[test]
    fn unknown_kind_or_missing_field_returns_error() {
        assert!(serde_json::from_str::<PageEvent>(r#"{"kind":"beep"}"#).is_err());
        assert!(serde_json::from_str::<PageEvent>(r#"{"kind":"dialog","type":"alert"}"#).is_err());
        assert!(serde_json::from_str::<PageEvent>("[]").is_err());
    }
}

#[cfg(test)]
mod view_tests {
    use std::cell::RefCell;

    use gpui::{Entity, Modifiers, TestAppContext, VisualTestContext};

    use super::*;
    use crate::ui::testing::{look, stage};

    fn download(id: i64, state: &str) -> PageEvent {
        PageEvent::Download {
            download: Download {
                id,
                filename: "report.pdf".into(),
                state: state.into(),
                save_path: "/tmp/report.pdf".into(),
            },
        }
    }

    /// The toast view; the list holds every id `reveal` was given.
    fn toast(
        cx: &mut TestAppContext,
    ) -> (
        Entity<PageEventToast>,
        Rc<RefCell<Vec<i64>>>,
        &mut VisualTestContext,
    ) {
        let revealed: Rc<RefCell<Vec<i64>>> = Rc::default();
        let (toast, _, cx) = stage(cx, {
            let revealed = revealed.clone();
            move |_| PageEventToast::new(move |id, _, _| revealed.borrow_mut().push(id), look())
        });
        (toast, revealed, cx)
    }

    fn push(event: PageEvent, toast: &Entity<PageEventToast>, cx: &mut VisualTestContext) {
        toast.update(cx, |toast, cx| toast.page_event(event, cx));
        cx.run_until_parked();
    }

    fn wait(ms: u64, cx: &mut VisualTestContext) {
        cx.executor().advance_clock(Duration::from_millis(ms));
        cx.run_until_parked();
    }

    /// The keys of the notices on screen, oldest first.
    fn showing(toast: &Entity<PageEventToast>, cx: &mut VisualTestContext) -> Vec<u64> {
        toast.read_with(cx, |toast, _| {
            toast.queue.items().iter().map(|item| item.key).collect()
        })
    }

    #[gpui::test]
    fn notice_disappears_by_itself_after_6_seconds(cx: &mut TestAppContext) {
        let (toast, _, cx) = toast(cx);
        assert!(cx.debug_bounds("page-event-toast-1").is_none());
        push(download(1, "completed"), &toast, cx);
        assert!(cx.debug_bounds("page-event-toast-1").is_some());
        wait(SHOW_MS - 1, cx);
        assert_eq!(showing(&toast, cx), vec![1]);
        wait(1, cx);
        assert!(showing(&toast, cx).is_empty());
    }

    #[gpui::test]
    fn each_notice_disappears_on_its_own_time(cx: &mut TestAppContext) {
        let (toast, _, cx) = toast(cx);
        push(download(1, "completed"), &toast, cx);
        wait(4000, cx);
        push(download(2, "completed"), &toast, cx);
        wait(2000, cx);
        assert_eq!(showing(&toast, cx), vec![2]);
        wait(3999, cx);
        assert_eq!(showing(&toast, cx), vec![2]);
        wait(1, cx);
        assert!(showing(&toast, cx).is_empty());
    }

    #[gpui::test]
    fn fourth_notice_pushes_out_oldest(cx: &mut TestAppContext) {
        let (toast, _, cx) = toast(cx);
        for id in 1..=4 {
            push(download(id, "completed"), &toast, cx);
        }
        assert_eq!(showing(&toast, cx), vec![2, 3, 4]);
        let second = cx.debug_bounds("page-event-toast-2").unwrap();
        let third = cx.debug_bounds("page-event-toast-3").unwrap();
        // Oldest on top, 6px apart.
        assert_eq!(third.top(), second.bottom() + px(6.0));
    }

    #[gpui::test]
    fn notice_sits_16_from_window_right_and_is_at_most_420_wide(cx: &mut TestAppContext) {
        let (toast, _, cx) = toast(cx);
        push(
            PageEvent::Dialog {
                dialog_type: "confirm".into(),
                message: "Are you sure you want to leave? ".repeat(4),
                accept: false,
            },
            &toast,
            cx,
        );
        let viewport = cx.update(|window, _| window.viewport_size());
        let notice = cx.debug_bounds("page-event-toast-1").unwrap();
        assert_eq!(notice.right(), viewport.width - px(16.0));
        assert_eq!(notice.size.width, px(420.0));
    }

    #[gpui::test]
    fn a_notice_leaves_the_field_of_the_chat_free(cx: &mut TestAppContext) {
        let (toast, _, cx) = toast(cx);
        let window = cx.update(|window, _| window.viewport_size());
        let (width, height) = (f32::from(window.width), window.height);
        // Beside the page at its narrowest, and over all of it.
        for (name, chat) in [
            ("page-event-toast-1", 420.0),
            ("page-event-toast-2", width - 360.0),
            ("page-event-toast-3", width),
        ] {
            toast.update(cx, |toast, _| toast.beside_chat(chat));
            let long = PageEvent::NotSaved {
                error: "no space left ".repeat(20),
            };
            push(long, &toast, cx);
            let notice = cx.debug_bounds(name).unwrap();
            assert!(
                notice.left() >= px(16.0) && notice.top() >= px(0.0),
                "{chat}"
            );
            let beside = notice.right() <= px(width - chat - 16.0);
            assert!(
                beside || notice.bottom() < height / 2.0,
                "{chat} {notice:?}"
            );
            wait(SHOW_MS, cx);
        }
    }

    #[gpui::test]
    fn clicking_show_in_folder_reports_that_download(cx: &mut TestAppContext) {
        let (toast, revealed, cx) = toast(cx);
        push(download(7, "completed"), &toast, cx);
        let button = cx.debug_bounds("page-event-reveal-1").unwrap().center();
        cx.simulate_click(button, Modifiers::none());
        cx.run_until_parked();
        assert_eq!(*revealed.borrow(), vec![7]);
        // The notice stays until its time is up.
        assert_eq!(showing(&toast, cx), vec![1]);
    }

    #[gpui::test]
    fn the_notice_about_an_open_folder_stays_until_it_is_closed(cx: &mut TestAppContext) {
        let (toast, _, cx) = toast(cx);
        let folder = r"D:\data".to_owned();
        push(PageEvent::FolderOpen { folder }, &toast, cx);
        for id in 1..=4 {
            push(download(id, "completed"), &toast, cx);
        }
        assert_eq!(showing(&toast, cx), vec![1, 4, 5]);
        wait(SHOW_MS * 100, cx);
        assert_eq!(showing(&toast, cx), vec![1]);
        let close = cx.debug_bounds("page-event-close-1").unwrap().center();
        cx.simulate_click(close, Modifiers::none());
        cx.run_until_parked();
        assert!(showing(&toast, cx).is_empty());
    }

    /// A notice in a window whose first start guide covers everything.
    struct UnderGuide(Entity<PageEventToast>);

    impl Render for UnderGuide {
        fn render(&mut self, window: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            let size = window.viewport_size();
            let guide = div().w(size.width).h(size.height).occlude();
            div().size_full().child(self.0.clone()).child(
                deferred(anchored().position(point(px(0.0), px(0.0))).child(guide))
                    .with_priority(10),
            )
        }
    }

    #[gpui::test]
    fn a_notice_lies_over_the_first_start_guide(cx: &mut TestAppContext) {
        let revealed: Rc<RefCell<Vec<i64>>> = Rc::default();
        let (view, cx) = cx.add_window_view({
            let revealed = revealed.clone();
            move |_, cx| {
                UnderGuide(cx.new(|_| {
                    PageEventToast::new(move |id, _, _| revealed.borrow_mut().push(id), look())
                }))
            }
        });
        let toast = view.read_with(cx, |view, _| view.0.clone());
        push(download(7, "completed"), &toast, cx);
        let button = cx.debug_bounds("page-event-reveal-1").unwrap().center();
        cx.simulate_click(button, Modifiers::none());
        assert_eq!(*revealed.borrow(), vec![7]);
    }

    #[gpui::test]
    fn unfinished_download_and_dialog_notices_have_no_button(cx: &mut TestAppContext) {
        let (toast, _, cx) = toast(cx);
        push(download(7, "interrupted"), &toast, cx);
        push(
            PageEvent::Dialog {
                dialog_type: "alert".into(),
                message: "hi".into(),
                accept: true,
            },
            &toast,
            cx,
        );
        assert_eq!(showing(&toast, cx), vec![1, 2]);
        assert!(cx.debug_bounds("page-event-reveal-1").is_none());
        assert!(cx.debug_bounds("page-event-reveal-2").is_none());
    }

    #[test]
    fn a_window_that_does_not_open_says_why() {
        let text = |lang, error: Option<&str>| {
            let event = PageEvent::WindowNotOpened {
                name: "Work".into(),
                error: error.map(str::to_owned),
            };
            toast_content(lang, &event).0
        };
        assert_eq!(text(Lang::En, None), "The window of Work is open already.");
        assert_eq!(
            text(Lang::En, Some("no shell")),
            "The window of Work did not open: no shell"
        );
        assert!(text(Lang::Ko, None).starts_with("Work "));
    }
}
