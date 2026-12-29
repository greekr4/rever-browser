//! The panel crates' views and stores as this app holds them, and what they ask of
//! the app: storage, script evaluation in the page, the egress IP, the page's sockets.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gpui::{App, ClipboardItem, Context, Entity, Task, prelude::*};
use rever_core::address::address_or_search;
use rever_core::traffic::{StoredRequest, TrafficStore};
use rever_formats::console_format::EvalReply;
use rever_tools_api::caller::as_saved_steps;
use rever_tools_api::tool::{TabInfo, TabOwner};
use rever_ui_apimap::api_map_panel::{ApiMapEvent, ApiMapPanel, MapView};
use rever_ui_client::{ClientHost, ClientPanel, ClientStore, ShelfFiles};
use rever_ui_console::console_panel::{ConsolePanel, Evaluate};
use rever_ui_console::exceptions_panel::ExceptionsPanel;
use rever_ui_console::wasm_panel::{self, WasmPanel};
use rever_ui_history::bookmark_bar::BookmarkBar;
use rever_ui_history::bookmarks::BookmarksStore;
use rever_ui_history::history::HistoryStore;
use rever_ui_history::history_panel::HistoryPanel;
use rever_ui_history::{HistoryCleared, OpenUrl};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::text_input::{CaretMoved, Edited, Submitted, TextInput};
use rever_ui_kit::theme::ThemeMode;
use rever_ui_menus::page_event_toast::{PageEvent, UserFile};
use rever_ui_repeater::repeater_panel::{RepeaterPanel, RepeaterSender};
use rever_ui_repeater::text_area::TextArea;
use rever_ui_repeater::ws_repeater_panel::WsRepeaterPanel;
use rever_ui_repeater::{RepeaterRequestSpec, RepeaterResponse, RepeaterStore, Source};
use rever_ui_state::{FileStorage, MemoryStorage, Storage};
use rever_ui_storage::cookies_panel::CookiesPanel;
use rever_ui_traffic::detail_drawer::{DetailDrawer, DetailDrawerEvent};
use rever_ui_traffic::store::TrafficState;
use rever_ui_traffic::traffic_list::{TrafficList, TrafficListEvent};
use rever_ui_websocket::{LiveSocket, SendOutcome, SendRequest, WebSocketPanel, WsHost};
use rever_ui_workflows::core::store::WorkflowsStore;
use rever_ui_workflows::core::workflow_panel::WorkflowPanel;
use rever_ui_workflows::host::{
    CliRunPayload, CliRunResult, OnProgress, PipeProgress, ToolInfo, TrafficCall, WorkflowHost,
    WorkflowRunStep, WorkflowStepProgress,
};
use rever_ui_workflows::pipeline::resolve::ResolvedPipeNode;
use serde_json::json;
use servo::JSValue;

use crate::app::{Browser, data_dir};
use crate::bridge;
use crate::copy_curl::request_as_curl;
use crate::storage_host::StorageBridge;

/// The interface's own settings file in the shared data folder. The Electron app keeps
/// these keys in Chromium's Local Storage and has no file of this name.
const STORAGE_FILE: &str = "rust-ui-storage.json";

/// The API map's Tree or Flow, as the user last picked it.
const APIMAP_VIEW: &str = "rev:apimap-view";

/// The API map's "hide static" toggle, as the user last left it ("1" / "0").
// A new key: a "0" under the old `rev:apimap-hide-static` was saved by a build whose
// switch started off, so it is ignored.
const APIMAP_HIDE_STATIC: &str = "rev:apimap-hide-static-v2";

/// How many agents of an API scan run at once, as the user last typed it. Empty is the
/// number a scan starts with.
const SCAN_AGENTS: &str = "rev:scan-agents";

/// The folder of the data dir the Client shelf keeps one file per site in.
const CLIENT_SHELF_DIR: &str = "client-shelf";

/// How long the Client shelf waits for a response.
const NATIVE_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Shows a notice in the window's corner.
pub(crate) type Tell = Rc<dyn Fn(PageEvent)>;

fn open_storage(persist: bool, tell: Tell) -> Rc<dyn Storage> {
    if !persist {
        return Rc::new(MemoryStorage::new());
    }
    let storage = FileStorage::open(data_dir().join(STORAGE_FILE));
    Rc::new(Watched::new(storage, UserFile::Settings, tell))
}

/// The files of the Client shelf in `dir`.
fn shelf_files(dir: std::path::PathBuf, tell: Tell) -> ShelfFiles {
    ShelfFiles::new(dir).on_set_aside(move |file| {
        let what = UserFile::Requests;
        tell(PageEvent::Unreadable { what, file });
    })
}

/// Tells what went wrong with the list of verified hosts, at the start and at a change.
pub(crate) fn tell_hosts<T>(
    tell: &Tell,
    hosts: &rever_scope::owned::OwnedHostStore,
    changed: std::io::Result<T>,
) {
    if let Some(file) = hosts.take_set_aside() {
        let what = UserFile::Hosts;
        tell(PageEvent::Unreadable { what, file });
    }
    if let Err(error) = changed {
        tell(PageEvent::NotSaved {
            error: error.to_string(),
        });
    }
}

/// A storage that tells the user what goes wrong with its file. Most of its callers have
/// nowhere to show an error.
struct Watched<S> {
    storage: S,
    what: UserFile,
    tell: Tell,
    /// The last save failed. The user knows, so the next ones that fail are quiet.
    failing: Cell<bool>,
}

impl<S: Storage> Watched<S> {
    fn new(storage: S, what: UserFile, tell: Tell) -> Self {
        Self {
            storage,
            what,
            tell,
            failing: Cell::new(false),
        }
    }

    fn told(&self, saved: std::io::Result<()>) -> std::io::Result<()> {
        if let Some(file) = self.storage.take_set_aside() {
            let what = self.what;
            (self.tell)(PageEvent::Unreadable { what, file });
        }
        let failed_before = self.failing.replace(saved.is_err());
        if let (Err(error), false) = (&saved, failed_before) {
            (self.tell)(PageEvent::NotSaved {
                error: error.to_string(),
            });
        }
        saved
    }
}

impl<S: Storage> Storage for Watched<S> {
    fn get(&self, key: &str) -> Option<String> {
        self.storage.get(key)
    }

    fn set(&self, key: &str, value: &str) -> std::io::Result<()> {
        self.told(self.storage.set(key, value))
    }

    fn remove(&self, key: &str) -> std::io::Result<()> {
        self.told(self.storage.remove(key))
    }

    fn set_later(&self, key: &str, value: &str) {
        self.storage.set_later(key, value);
    }

    fn waits(&self) -> bool {
        self.storage.waits()
    }

    fn write_waiting(&self) -> std::io::Result<()> {
        if !self.storage.waits() {
            return Ok(());
        }
        self.told(self.storage.write_waiting())
    }

    fn opened_unreadable(&self) -> bool {
        self.storage.opened_unreadable()
    }
}

/// The API Map's "Hide static" switch: on unless the user turned it off. Only the API
/// Map reads it. An API scan's outputs do not: they always keep framework files out,
/// and the HTML report has a switch of its own.
pub(crate) fn hides_static(storage: &dyn Storage) -> bool {
    storage.get(APIMAP_HIDE_STATIC).as_deref() != Some("0")
}

fn save(storage: &dyn Storage, key: &str, value: &str) {
    if let Err(error) = storage.set(key, value) {
        eprintln!("rever: {key} was not saved: {error}");
    }
}

/// The history crate's stores write through their own `Storage` trait; this hands them
/// the app's storage.
struct HistoryStorage(Rc<dyn Storage>);

impl rever_ui_history::storage::Storage for HistoryStorage {
    fn get(&self, key: &str) -> Option<String> {
        self.0.get(key)
    }

    fn set(&mut self, key: &str, value: &str) {
        if let Err(error) = self.0.set(key, value) {
            eprintln!("rever: {key} was not saved yet: {error}");
            // Nobody hears of it, so it is tried again with the next write.
            self.0.set_later(key, value);
        }
    }
}

/// How long a change waits for its write, so that the address, the title and the calls of
/// one page load are one write.
const WRITE_AFTER: Duration = Duration::from_millis(300);
/// How far two such writes are apart, for a page that counts in its title or polls its API.
const WRITE_EVERY: Duration = Duration::from_secs(3);

/// When the changes that wait in the stores were written last, and whether they will be.
#[derive(Default)]
struct Writes {
    at: Cell<Option<Instant>>,
    due: Cell<bool>,
    /// A turn or a scan went on at the last look.
    working: Cell<bool>,
}

/// What outlives a change of language or theme.
#[derive(Clone)]
pub(crate) struct Stores {
    /// The capture store the network tap and the console fill.
    pub traffic: Arc<Mutex<TrafficStore>>,
    /// The traffic list's rows and selection, shared with the detail drawer.
    pub traffic_state: Entity<TrafficState>,
    pub history: Entity<HistoryStore>,
    pub bookmarks: Entity<BookmarksStore>,
    pub storage: Rc<dyn Storage>,
    pub tell: Tell,
    /// The Client shelf: the API of each site, read back from the data folder.
    pub client: Entity<ClientStore>,
    /// The request the Client shelf's editor holds, and its responses.
    pub client_editor: Entity<RepeaterStore>,
    /// The same for the Repeater. "Send to repeater" loads a request here.
    pub repeater: Entity<RepeaterStore>,
    writes: Rc<Writes>,
}

impl Stores {
    /// `persist` false keeps history, bookmarks, settings and the Client shelf in
    /// memory only.
    pub fn new(traffic: Arc<Mutex<TrafficStore>>, persist: bool, tell: Tell, cx: &mut App) -> Self {
        let storage = open_storage(persist, tell.clone());
        let shelf_files =
            persist.then(|| shelf_files(data_dir().join(CLIENT_SHELF_DIR), tell.clone()));
        Self::with(traffic, storage, shelf_files, tell, cx)
    }

    fn with(
        traffic: Arc<Mutex<TrafficStore>>,
        storage: Rc<dyn Storage>,
        shelf_files: Option<ShelfFiles>,
        tell: Tell,
        cx: &mut App,
    ) -> Self {
        let boxed = || Box::new(HistoryStorage(storage.clone()));
        let stores = Self {
            traffic,
            traffic_state: cx.new(|_| TrafficState::default()),
            history: cx.new(|_| HistoryStore::new(boxed())),
            bookmarks: cx.new(|_| BookmarksStore::new(boxed())),
            storage: storage.clone(),
            tell,
            client: cx.new(|_| ClientStore::new(shelf_files)),
            client_editor: cx.new(|_| RepeaterStore::new()),
            repeater: cx.new(|_| RepeaterStore::new()),
            writes: Rc::default(),
        };
        // The stores are held here: a window that closed has let go of them by then.
        let at_the_end = stores.clone();
        cx.on_app_quit(move |cx| {
            at_the_end.write_waiting(cx);
            async {}
        })
        .detach();
        stores
    }

    fn waits(&self, cx: &App) -> bool {
        self.storage.waits() || self.history.read(cx).waits() || self.client.read(cx).waits()
    }

    /// Writes what waits in the stores, now.
    pub fn write_waiting(&self, cx: &mut App) {
        self.client.update(cx, |client, _| client.write_waiting());
        // The history is in the file of the settings: both are one write.
        self.history
            .update(cx, |history, _| history.write_waiting());
        if let Err(error) = self.storage.write_waiting() {
            eprintln!("rever: the settings were not saved: {error}");
        }
    }

    /// Sees to it that what waits in the stores is written: soon, but not all the time. At once
    /// when nobody is `working` any more: whoever waited for the turn or the scan reads the
    /// files now.
    pub fn write_soon(&self, working: bool, cx: &mut App) {
        if self.writes.working.replace(working) && !working {
            self.write_waiting(cx);
        }
        if self.writes.due.get() || !self.waits(cx) {
            return;
        }
        self.writes.due.set(true);
        let now = cx.background_executor().now();
        let next = self.writes.at.get().map(|at| at + WRITE_EVERY);
        let wait = next.map_or(WRITE_AFTER, |next| {
            next.saturating_duration_since(now).max(WRITE_AFTER)
        });
        let stores = self.clone();
        cx.spawn(async move |cx| {
            cx.background_executor().timer(wait).await;
            cx.update(|cx| {
                stores.writes.due.set(false);
                stores.writes.at.set(Some(cx.background_executor().now()));
                stores.write_waiting(cx);
            });
        })
        .detach();
    }
}

/// The views that take language and theme when they are made.
pub(crate) struct Views {
    pub address: Entity<TextInput>,
    pub composer: Entity<TextArea>,
    /// Shared editor for the queued message being changed in place.
    pub queue_editor: Entity<TextArea>,
    /// The target-URL field of the Red Team dialog.
    pub redteam_target: Entity<TextInput>,
    /// The page-budget field of the Red Team dialog.
    pub redteam_pages: Entity<TextInput>,
    pub scan_agents: Entity<TextInput>,
    pub traffic: Entity<TrafficList>,
    pub drawer: Entity<DetailDrawer>,
    pub console: Entity<ConsolePanel>,
    pub exceptions: Entity<ExceptionsPanel>,
    pub wasm: Entity<WasmPanel>,
    pub websocket: Entity<WebSocketPanel>,
    pub history: Entity<HistoryPanel>,
    pub bookmark_bar: Entity<BookmarkBar>,
    pub storage: Entity<CookiesPanel>,
    pub apimap: Entity<ApiMapPanel>,
    pub repeater: Entity<RepeaterPanel>,
    pub wsrepeater: Entity<WsRepeaterPanel>,
    pub client: Entity<ClientPanel>,
    pub workflows: Entity<WorkflowPanel>,
    pub workflows_store: Entity<WorkflowsStore>,
}

impl Views {
    pub fn new(
        stores: &Stores,
        lang: Lang,
        theme_mode: ThemeMode,
        browser: Arc<dyn rever_tools_api::tool::Browser>,
        tools: Arc<rever_tools_api::tool::ToolContext>,
        cx: &mut Context<Browser>,
    ) -> Self {
        let address = cx.new(|cx| TextInput::new(lang.t("toolbar.addressPlaceholder"), cx));
        cx.subscribe(&address, |this, _, _: &Edited, _| this.address_bar.typed())
            .detach();
        cx.subscribe(&address, |this, _, _: &CaretMoved, _| {
            this.address_bar.caret_moved()
        })
        .detach();
        cx.subscribe(&address, |this, _, event: &Submitted, cx| {
            this.address_bar.sent();
            // The page's own address was not typed: an odd one (`blob:`) is no search either.
            if event.0 == this.tabs[this.active].url {
                this.navigate(&event.0, cx)
            } else {
                this.navigate(&address_or_search(&event.0), cx)
            }
        })
        .detach();
        // Several lines: Enter sends, Shift+Enter breaks the line.
        let composer = cx.new(|cx| TextArea::message(lang.t("chat.placeholder"), cx));
        cx.subscribe(&composer, |this, _, event: &Submitted, cx| {
            this.send_chat(&event.0, cx)
        })
        .detach();
        // Enter in a queued row's editor commits the edit in place.
        let queue_editor = cx.new(|cx| TextArea::message(lang.t("chat.placeholder"), cx));
        cx.subscribe(&queue_editor, |this, _, _: &Submitted, cx| {
            this.commit_queue_edit(cx)
        })
        .detach();
        let redteam_target =
            cx.new(|cx| TextInput::new(lang.t("scan.bar.placeholder"), cx).ellipsis());
        cx.subscribe(&redteam_target, |this, _, _: &Edited, cx| {
            this.scan_target_edited(cx)
        })
        .detach();
        cx.subscribe(&redteam_target, |this, _, _: &Submitted, cx| {
            this.ask_or_start_redteam(cx)
        })
        .detach();
        let redteam_pages = cx.new(|cx| {
            TextInput::new(
                crate::scan::pages_placeholder(crate::scan::ScanPurpose::default()),
                cx,
            )
        });

        let scan_agents = cx.new(|cx| {
            let mut input = TextInput::new(crate::scan::AGENTS_PLACEHOLDER, cx);
            input.set_text(stores.storage.get(SCAN_AGENTS).unwrap_or_default(), cx);
            input
        });
        cx.subscribe(&scan_agents, |this, input, _: &Edited, cx| {
            let typed = input.read(cx).text().trim().to_owned();
            save(this.stores.storage.as_ref(), SCAN_AGENTS, &typed);
        })
        .detach();

        let (store, state) = (stores.traffic.clone(), stores.traffic_state.clone());
        let traffic =
            cx.new(|cx| TrafficList::new(store.clone(), state.clone(), lang, theme_mode, cx));
        cx.subscribe(&traffic, |this, _, event: &TrafficListEvent, cx| {
            match event {
                TrafficListEvent::PushDraft(text) => this.push_draft(text, cx),
                TrafficListEvent::SendToRepeater(id) => this.load_repeater(id, cx),
                TrafficListEvent::SendToIntruder(id) => {
                    this.open_intruder_with(Some(id.clone()), cx)
                }
            }
            cx.notify();
        })
        .detach();
        let drawer = cx.new(|cx| DetailDrawer::new(store.clone(), state, lang, theme_mode, cx));
        let jar = browser.clone();
        cx.subscribe(
            &drawer,
            move |this, _, event: &DetailDrawerEvent, cx| match event {
                DetailDrawerEvent::PushDraft(text) => this.push_draft(text, cx),
                DetailDrawerEvent::SendToRepeater(id) => this.load_repeater(id, cx),
                DetailDrawerEvent::CopyCurl(id) => this.copy_as_curl(id, jar.clone(), cx),
                DetailDrawerEvent::CopyUrl(id) => {
                    if let Some(row) = this.shown_request(id, cx) {
                        this.finish_copy(id, Ok(row.url), cx)
                    }
                }
                DetailDrawerEvent::Opened => this.show_request(cx),
            },
        )
        .detach();

        let console = cx.new(|cx| ConsolePanel::new(store.clone(), lang, theme_mode, cx));
        cx.subscribe(&console, |this, _, event: &Evaluate, _| {
            this.evaluate_console(&event.0)
        })
        .detach();
        let exceptions = cx.new(|cx| ExceptionsPanel::new(store.clone(), lang, theme_mode, cx));
        let wasm = cx.new(|cx| WasmPanel::new(store.clone(), lang, theme_mode, cx));
        cx.subscribe(&wasm, |this, _, event: &wasm_panel::PushDraft, cx| {
            this.push_draft(&event.0, cx)
        })
        .detach();
        let page_sockets = Arc::new(PageSockets {
            browser: browser.clone(),
        });
        let websocket =
            cx.new(|cx| WebSocketPanel::new(store, page_sockets.clone(), lang, theme_mode, cx));

        let history = cx.new(|cx| HistoryPanel::new(stores.history.clone(), lang, theme_mode, cx));
        cx.subscribe(&history, |this, _, event: &OpenUrl, cx| {
            this.open_url(&event.0, cx)
        })
        .detach();
        // Clearing all history also clears the scan summaries kept between API scans:
        // they hold the hosts and paths a scan saw.
        cx.subscribe(&history, |_, _, _: &HistoryCleared, _| {
            let store = crate::summary_store::Store::new(&data_dir());
            if let Err(error) = store.clear() {
                eprintln!("rever: the saved endpoint summaries were not cleared: {error}");
            }
        })
        .detach();
        let bookmark_bar =
            cx.new(|cx| BookmarkBar::new(stores.bookmarks.clone(), lang, theme_mode, cx));
        cx.subscribe(&bookmark_bar, |this, _, event: &OpenUrl, cx| {
            this.open_url(&event.0, cx)
        })
        .detach();

        let storage = cx.new(|cx| {
            CookiesPanel::new(
                Rc::new(StorageBridge::new(browser.clone())),
                lang,
                theme_mode,
                cx,
            )
        });
        let view = stores
            .storage
            .get(APIMAP_VIEW)
            .as_deref()
            .and_then(MapView::parse)
            .unwrap_or_default();
        let hide_static = hides_static(stores.storage.as_ref());
        let traffic_store = stores.traffic.clone();
        let apimap =
            cx.new(|cx| ApiMapPanel::new(traffic_store, view, hide_static, lang, theme_mode, cx));
        cx.subscribe(&apimap, |this, _, event: &ApiMapEvent, cx| match event {
            ApiMapEvent::OpenRequest(id) => {
                this.stores.traffic_state.update(cx, |state, cx| {
                    state.open_detail(id);
                    cx.notify();
                });
                // The same request picked again still comes forward.
                this.show_request(cx);
            }
            ApiMapEvent::ViewChanged(view) => {
                save(this.stores.storage.as_ref(), APIMAP_VIEW, view.as_str());
            }
            ApiMapEvent::HideStaticChanged(on) => {
                save(
                    this.stores.storage.as_ref(),
                    APIMAP_HIDE_STATIC,
                    if *on { "1" } else { "0" },
                );
            }
        })
        .detach();
        let repeater = {
            let store = stores.repeater.clone();
            let sender = Arc::new(RepeaterBridge {
                browser: browser.clone(),
            });
            cx.new(|cx| RepeaterPanel::new(store, sender, lang, theme_mode, cx))
        };
        let wsrepeater = cx.new(|cx| {
            WsRepeaterPanel::new(stores.traffic.clone(), page_sockets, lang, theme_mode, cx)
        });
        let client = {
            let (shelf, editor) = (stores.client.clone(), stores.client_editor.clone());
            let traffic = stores.traffic.clone();
            cx.new(|cx| {
                let host = Arc::new(NativeSender);
                ClientPanel::new(shelf, editor, traffic, host, lang, theme_mode, cx)
            })
        };
        let workflows_store = cx.new(|_| {
            let file = WorkflowsFile {
                path: workflows_file(),
                earlier: stores.storage.clone(),
                unreadable: Cell::default(),
                set_aside: RefCell::default(),
            };
            let tell = stores.tell.clone();
            WorkflowsStore::new(Rc::new(Watched::new(file, UserFile::Workflows, tell)))
        });
        let workflows = {
            let store = workflows_store.clone();
            let registry = Rc::new(rever_ui_workflows::default_registry());
            let host = Rc::new(WorkflowTools { context: tools });
            cx.new(|cx| WorkflowPanel::new(store, registry, host, lang, theme_mode, cx))
        };

        Self {
            address,
            composer,
            queue_editor,
            redteam_target,
            redteam_pages,
            scan_agents,
            traffic,
            drawer,
            console,
            exceptions,
            wasm,
            websocket,
            history,
            bookmark_bar,
            storage,
            apimap,
            repeater,
            wsrepeater,
            client,
            workflows,
            workflows_store,
        }
    }
}

impl Browser {
    /// The captured request the detail shows. The detail keeps a copy of its own for when
    /// newer traffic pushed the row out of the capture.
    fn shown_request(&self, id: &str, cx: &App) -> Option<StoredRequest> {
        let captured = self.stores.traffic.lock().unwrap().get(id).cloned();
        captured.or_else(|| {
            let detail = self.views.drawer.read(cx).content()?.read(cx);
            detail.request().filter(|row| row.request_id == id).cloned()
        })
    }

    /// "Copy as cURL": the line needs the cookies of `jar` when the capture has none.
    fn copy_as_curl(
        &mut self,
        id: &str,
        jar: Arc<dyn rever_tools_api::tool::Browser>,
        cx: &mut Context<Self>,
    ) {
        let Some(row) = self.shown_request(id, cx) else {
            return;
        };
        let lang = self.lang;
        cx.spawn(async move |this, cx| {
            let line = request_as_curl(&row, jar.as_ref(), lang).await;
            let _ = this.update(cx, |this, cx| this.finish_copy(&row.request_id, line, cx));
        })
        .detach();
    }

    /// Put a copied text on the clipboard, or say in the detail why there is none.
    fn finish_copy(&mut self, id: &str, text: Result<String, String>, cx: &mut Context<Self>) {
        let note = text.map(|text| {
            cx.write_to_clipboard(ClipboardItem::new_string(text));
            self.lang.t("copy.toClipboard").to_owned()
        });
        self.views
            .drawer
            .update(cx, |drawer, cx| drawer.show_note(id, note, cx));
    }
}

/// The file the macro and CLI tools keep the workflows in.
pub fn workflows_file() -> std::path::PathBuf {
    crate::app::data_dir().join(rever_tools_automation::store::WORKFLOWS_FILE)
}

/// The Workflows panel's storage: the tools' file, so the workflow the agent saves is
/// the one the panel lists. Both sides write the same JSON.
struct WorkflowsFile {
    path: std::path::PathBuf,
    /// Where the panel kept the list before it shared the file.
    earlier: Rc<dyn rever_ui_state::Storage>,
    /// The file could not be read when the panel asked for it, so the panel is without it.
    unreadable: Cell<bool>,
    /// The name an unreadable file got, until the user was told.
    set_aside: RefCell<Option<String>>,
}

impl rever_ui_state::Storage for WorkflowsFile {
    fn get(&self, key: &str) -> Option<String> {
        let read = rever_tools_automation::store::load(&self.path);
        self.unreadable.set(read.is_err());
        std::fs::read_to_string(&self.path).ok().or_else(|| {
            let earlier = self.earlier.get(key)?;
            if let Err(error) = rever_tools_automation::store::adopt(&self.path, &earlier) {
                eprintln!("rever: the earlier workflows: {error}");
            }
            Some(earlier)
        })
    }

    fn set(&self, _: &str, value: &str) -> std::io::Result<()> {
        let read = rever_tools_automation::store::load(&self.path)
            .inspect_err(|error| eprintln!("rever: {error}"));
        let unreadable = read.is_err() || self.unreadable.get();
        let aside = rever_core::kept_file::save(&self.path, value.as_bytes(), unreadable)?;
        *self.set_aside.borrow_mut() = aside;
        self.unreadable.set(false);
        Ok(())
    }

    fn remove(&self, _: &str) -> std::io::Result<()> {
        std::fs::remove_file(&self.path)
    }

    fn take_set_aside(&self) -> Option<String> {
        self.set_aside.take()
    }
}

/// The panel and the workflow executor each port the same TypeScript types: their
/// JSON form carries a value from one to the other.
fn recast<T: serde::Serialize, U: serde::de::DeserializeOwned>(value: &T) -> Result<U, String> {
    serde_json::to_value(value)
        .and_then(serde_json::from_value)
        .map_err(|error| error.to_string())
}

/// Run `work` on a thread with a tokio runtime of its own, and hand back its result.
/// The executor waits on tokio timers, and its tools are answered by this window's
/// thread, which must stay free meanwhile.
fn on_executor_thread<T: Send + 'static>(
    work: impl FnOnce(&tokio::runtime::Runtime) -> T + Send + 'static,
) -> futures::channel::oneshot::Receiver<Result<T, String>> {
    let (done, finished) = futures::channel::oneshot::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let result = runtime
            .map(|runtime| work(&runtime))
            .map_err(|error| error.to_string());
        let _ = done.send(result);
    });
    finished
}

const RUN_STOPPED: &str = "the run stopped";

/// The workflows panel's host: macros, pipelines and CLI commands run through the
/// tools and the executor the agent's `run_macro` and `cli_run` use.
struct WorkflowTools {
    context: Arc<rever_tools_api::tool::ToolContext>,
}

impl WorkflowHost for WorkflowTools {
    fn list_tools(&self, _: &mut App) -> Task<Vec<ToolInfo>> {
        use rever_tools_automation::bridge::{ToolRegistryHandle, list_tools};
        let allowed = list_tools(&self.context).unwrap_or_default();
        let registry = self.context.state::<ToolRegistryHandle>().get();
        let tools = registry
            .map(|registry| registry.defs())
            .unwrap_or_default()
            .into_iter()
            .filter(|def| allowed.contains(&def.name))
            .map(|def| ToolInfo {
                name: def.name,
                description: Some(def.description),
                input_schema: def.input_schema,
            })
            .collect();
        Task::ready(tools)
    }

    fn run(
        &self,
        steps: Vec<WorkflowRunStep>,
        on_progress: OnProgress<WorkflowStepProgress>,
        cx: &mut App,
    ) -> Task<Result<Vec<WorkflowStepProgress>, String>> {
        use futures::StreamExt;
        use rever_tools_automation::workflow_executor::{
            RunOptions, RunStep, StepProgress, run_workflow,
        };
        let steps: Vec<RunStep> = match recast(&steps) {
            Ok(steps) => steps,
            Err(error) => return Task::ready(Err(error)),
        };
        let context = self.context.clone();
        let (progress, mut seen) = futures::channel::mpsc::unbounded::<StepProgress>();
        let finished = on_executor_thread(move |runtime| {
            let mut report = |step| {
                let _ = progress.unbounded_send(step);
            };
            // An AI step's agent starts where the chat's does.
            let cwd = crate::app::data_dir().join("agent-scratch");
            let options = RunOptions {
                cwd: Some(cwd.to_string_lossy().into_owned()),
                ..RunOptions::default()
            };
            let run = run_workflow(&context, &steps, &mut report, &options);
            runtime.block_on(as_saved_steps(run))
        });
        cx.spawn(async move |cx| {
            while let Some(step) = seen.next().await {
                if let Ok(step) = recast(&step) {
                    cx.update(|cx| on_progress(step, cx));
                }
            }
            let steps = finished.await.map_err(|_| RUN_STOPPED.to_owned())??;
            steps.iter().map(recast).collect()
        })
    }

    fn run_pipeline(
        &self,
        nodes: Vec<ResolvedPipeNode>,
        on_progress: OnProgress<PipeProgress>,
        cx: &mut App,
    ) -> Task<Result<bool, String>> {
        use futures::StreamExt;
        use rever_tools_automation::workflow_executor as executor;
        let nodes: Vec<executor::ResolvedPipeNode> = match recast(&nodes) {
            Ok(nodes) => nodes,
            Err(error) => return Task::ready(Err(error)),
        };
        let context = self.context.clone();
        let (progress, mut seen) = futures::channel::mpsc::unbounded::<executor::PipeProgress>();
        let finished = on_executor_thread(move |runtime| {
            let mut report = |node| {
                let _ = progress.unbounded_send(node);
            };
            let run = executor::run_pipeline(&context, &nodes, &mut report);
            runtime.block_on(as_saved_steps(run));
        });
        cx.spawn(async move |cx| {
            while let Some(node) = seen.next().await {
                if let Ok(node) = recast(&node) {
                    cx.update(|cx| on_progress(node, cx));
                }
            }
            finished.await.map_err(|_| RUN_STOPPED.to_owned())??;
            Ok(true)
        })
    }

    fn cancel(&self, _: &mut App) {
        rever_tools_automation::workflow_executor::cancel_workflow(&self.context);
    }

    fn compile_cli(
        &self,
        request_ids: Vec<String>,
        _: &mut App,
    ) -> Task<Result<rever_cli_spec::cli_spec::CliData, String>> {
        use rever_tools_automation::cli_exec::compile_captured;
        Task::ready(compile_captured(
            &self.context,
            &request_ids,
            &Default::default(),
        ))
    }

    fn run_cli(&self, payload: CliRunPayload, cx: &mut App) -> Task<Result<CliRunResult, String>> {
        use rever_tools_automation::cli_exec::{CliRun, execute_cli};
        let context = self.context.clone();
        let finished = on_executor_thread(move |runtime| {
            let run = CliRun {
                base_url: &payload.base_url,
                writes: payload.writes,
                command: &payload.command,
                inputs: &payload.inputs,
            };
            runtime.block_on(execute_cli(&context, run))
        });
        cx.spawn(async move |_| {
            let result = finished.await.map_err(|_| RUN_STOPPED.to_owned())??;
            recast(&result)
        })
    }

    fn traffic(&self, _: &App) -> Vec<TrafficCall> {
        use rever_core::traffic::{ListFilter, MAX_ENTRIES, site_call};
        let store = self
            .context
            .traffic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let filter = ListFilter {
            limit: Some(MAX_ENTRIES),
            ..ListFilter::default()
        };
        // The store lists newest first; the editor wants capture order.
        store
            .list(&filter)
            .into_iter()
            .rev()
            .map(|row| TrafficCall {
                request_id: row.request_id.clone(),
                method: row.method.clone(),
                url: row.url.clone(),
                kind: site_call(row),
            })
            .collect()
    }
}

/// The repeater panel's sender: replays a request through the `fetch` of the tab that
/// sent it (the same engine path as the `repeater_send` tool), so it carries the
/// page's cookies/TLS. `send_raw` runs on a background thread, so blocking on
/// the bridge future is fine.
struct RepeaterBridge {
    browser: Arc<dyn rever_tools_api::tool::Browser>,
}

impl RepeaterSender for RepeaterBridge {
    fn sends_header(&self, name: &str) -> bool {
        rever_tools_http::page_sends_header(name)
    }

    fn is_page(&self) -> bool {
        true
    }

    fn send_raw(
        &self,
        spec: RepeaterRequestSpec,
        source: Option<&Source>,
    ) -> Result<RepeaterResponse, String> {
        let request = rever_tools_http::RequestSpec {
            url: spec.url,
            method: spec.method,
            headers: spec.headers.entries().iter().cloned().collect(),
            ..Default::default()
        }
        .with_body(spec.body, spec.body_base64)?;
        PageReplay {
            browser: self.browser.clone(),
            source: source.cloned(),
            by_hand: true,
        }
        .send(request)
    }
}

/// The Client shelf's sender: the request leaves this process through the probes' send
/// path and not through the page's `fetch`. No CORS rule applies, and the captured
/// `Cookie`, `Authorization`, `Origin`, `Referer` and `sec-*` headers go out as typed.
/// Scope and the scan's fence still gate it, and the server certificate is verified.
/// It does not pass the engine, so Match & Replace rules do not apply and the send
/// does not show in Traffic. `send_raw` runs on a background thread.
struct NativeSender;

impl RepeaterSender for NativeSender {
    fn sends_header(&self, name: &str) -> bool {
        !rever_tools_http::client_owned(name)
    }

    fn send_raw(
        &self,
        spec: RepeaterRequestSpec,
        _: Option<&Source>,
    ) -> Result<RepeaterResponse, String> {
        // The transport would leave such a row out without a word.
        for (name, value) in spec.headers.entries() {
            use reqwest::header::{HeaderName, HeaderValue};
            let fits = HeaderName::from_bytes(name.as_bytes()).is_ok()
                && HeaderValue::from_str(value).is_ok();
            if !fits && self.sends_header(name) {
                return Err(format!(
                    "the header {name:?} cannot be sent: HTTP has no such name or value"
                ));
            }
        }
        let request = rever_tools_http::replay_spec(
            spec.url,
            &spec.method,
            spec.headers.entries().iter().cloned(),
            None,
        )
        .with_body(spec.body, spec.body_base64)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;
        let outcome = runtime.block_on(rever_tools_http::send_verified(
            &request,
            NATIVE_SEND_TIMEOUT,
        ));
        Ok(native_response(outcome))
    }
}

impl ClientHost for NativeSender {
    fn generator(&self) -> String {
        format!("rever {}", env!("CARGO_PKG_VERSION"))
    }
}

/// What the native send path answered, as the repeater's editor shows a response. A
/// send that was refused (scope), held (the fence) or failed says why in `error`.
fn native_response(outcome: rever_tools_http::SendOutcome) -> RepeaterResponse {
    use rever_tools_http::NoAnswer;
    let mut headers = rever_ui_repeater::Headers::new();
    for (name, value) in outcome.headers {
        // A header sent more than once keeps every value, one per line, as a capture does.
        let value = match headers.get(&name) {
            Some(earlier) => format!("{earlier}\n{value}"),
            None => value,
        };
        headers.set(name, value);
    }
    RepeaterResponse {
        status: u32::from(outcome.status),
        status_text: String::new(),
        headers,
        body_byte_length: outcome.body.len() as u64,
        body: outcome.body,
        body_truncated: false,
        time_ms: outcome.elapsed_ms,
        error: outcome.error,
        error_key: match outcome.no_answer {
            // Its body broke off after the status came, and the error says so.
            _ if outcome.status != 0 => None,
            Some(NoAnswer::NoHost) => Some("client.failed.noHost"),
            Some(NoAnswer::Refused) => Some("client.failed.refused"),
            Some(NoAnswer::TimedOut) => Some("client.failed.timedOut"),
            Some(NoAnswer::Certificate) => Some("client.failed.certificate"),
            Some(NoAnswer::Redirects) | None => None,
        },
        sent_from: None,
    }
}

/// The origin of a URL, when it has one.
fn origin_of(url: &str) -> Option<String> {
    let origin = url::Url::parse(url).ok()?.origin();
    origin.is_tuple().then(|| origin.ascii_serialization())
}

/// The origin of the page that sent `row`, by its own `Origin` or `Referer`. Of a page load
/// these name the page before it, which is not the one that is shown.
pub(crate) fn page_of(row: &StoredRequest) -> Option<String> {
    if row.resource_type.eq_ignore_ascii_case("document") {
        return None;
    }
    let named = |wanted: &str| {
        let mut headers = row.request_headers.iter().flatten();
        let (_, value) = headers.find(|(name, _)| name.eq_ignore_ascii_case(wanted))?;
        origin_of(value)
    };
    named("origin").or_else(|| named("referer"))
}

/// The tab a request to `url` is sent again from. Its page has the origin of the page that
/// made the request, or that of the request: from another one the browser refuses the send or
/// answers it for that page. The tab that sent it comes first, then the one in front, then any
/// other of the user's. A request that no page sent goes from the tab in front, whatever that
/// shows. `Err` says which address to open.
fn sending_tab<'a>(
    tabs: &'a [TabInfo],
    source: Option<&Source>,
    url: &str,
) -> Result<&'a TabInfo, String> {
    let front = tabs.iter().find(|tab| tab.active);
    let Some(source) = source else {
        return front.ok_or_else(|| "no tab is open to send it from".to_owned());
    };
    let page = source.page.clone();
    let mut origins: Vec<String> = page.into_iter().chain(origin_of(url)).collect();
    origins.dedup();
    let sender = source
        .tab
        .and_then(|number| tabs.iter().find(|tab| tab.number == number));
    let users = tabs
        .iter()
        .filter(|tab| tab.opened_by == TabOwner::User && !tab.in_scan);
    let tab = sender
        .into_iter()
        .chain(front)
        .chain(users)
        .find(|tab| origin_of(&tab.url).is_some_and(|shown| origins.contains(&shown)));
    tab.ok_or_else(|| {
        let gone = match (source.tab, sender) {
            (Some(number), Some(tab)) => format!(
                "tab t{number}, which sent this request, shows {} now",
                origin_of(&tab.url).as_deref().unwrap_or("no site")
            ),
            (Some(number), None) => {
                format!("tab t{number}, which sent this request, is closed")
            }
            (None, _) => "Rever knows no open tab that sent this request".to_owned(),
        };
        let address = origins.first().map_or(url, String::as_str);
        let wanted = match origins.is_empty() {
            true => url.to_owned(),
            false => origins.join(" or "),
        };
        format!("{gone}, and no tab of yours shows {wanted}. Open {address} and send again.")
    })
}

/// Replays one request through the `fetch` of a tab ([`sending_tab`], the Repeater's send
/// path), so it carries the page's cookies/TLS. Shared by the Repeater panel and
/// the Intruder (대량 전송) / Sequencer tools; `send` blocks, so callers run it off
/// the main thread. It does NOT check scope or the mass-send fence — the Intruder
/// gates each target with `rever_scope::fence::active_send_block` before calling.
pub(crate) struct PageReplay {
    pub(crate) browser: Arc<dyn rever_tools_api::tool::Browser>,
    /// The page that sent the request, `None` for one that was typed.
    pub(crate) source: Option<Source>,
    /// The user pressed Send for this one request. The rules of the Scope editor are for
    /// what sends by itself.
    pub(crate) by_hand: bool,
}

/// What the engine answers a script for a page that has no document yet: a tab that slept
/// and wakes for this send. It says the same when a page goes while its script runs, so
/// only a script that sends nothing may be asked again.
const NO_DOCUMENT: [&str; 2] = ["DocumentNotFound", "WebViewNotReady"];
/// How long a send waits for the first document of a tab.
const WAKE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

impl PageReplay {
    pub(crate) fn send(
        &self,
        spec: rever_tools_http::RequestSpec,
    ) -> Result<RepeaterResponse, String> {
        let tabs = block_on_timers(self.browser.tabs())?;
        let from = sending_tab(&tabs, self.source.as_ref(), &spec.url)?;
        let page = self.browser.for_tab_number(from.number);
        let page = page.ok_or_else(|| format!("tab t{} is closed", from.number))?;
        let request = rever_tools_http::RequestSpec {
            // Match & Replace URL rules rewrite the replayed target here, where the
            // app sets the URL itself; header rules ride the shared network editor.
            url: rever_scope::match_replace::rewrite_url(&spec.url),
            ..spec
        };
        let expression = rever_tools_http::repeater::build_eval_expression(&request);
        let value = block_on_timers(async {
            let started = std::time::Instant::now();
            while started.elapsed() < WAKE_WAIT
                && matches!(page.evaluate("1").await, Err(error) if NO_DOCUMENT.contains(&error.as_str()))
            {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            // A tab that slept has a page of its own by now, with an id of its own.
            let tabs = self.browser.tabs().await?;
            let shown = tabs.iter().find(|tab| tab.number == from.number);
            let id = shown.map_or(from.id, |tab| tab.id);
            // The hook judges where a redirect leads: the page would read its 204 as an answer.
            let fetch = if self.by_hand {
                // An agent may have worked in this page.
                rever_scope::fence::user_acts(id);
                rever_scope::scope::PageFetch::by_hand(id, &request.url)
            } else {
                rever_scope::scope::PageFetch::new(id, &request.url)
            };
            let answer = page.evaluate(&expression).await;
            match fetch.stopped() {
                Some(error) => Ok(serde_json::json!({ "status": 0, "error": error })),
                None => answer,
            }
        })?;
        let mut response: RepeaterResponse =
            serde_json::from_value(value).map_err(|error| error.to_string())?;
        let site = rever_core::traffic::host_of(&from.url);
        // An empty tab has no site.
        let from = format!("t{} {site}", from.number);
        response.sent_from = Some(from.trim_end().to_owned());
        Ok(response)
    }
}

/// Runs a page call from a panel's worker thread. A promise result is polled with
/// tokio's timer, so a plain executor panicked ("no reactor running") and aborted the
/// app on Send to repeater.
fn block_on_timers<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a current-thread runtime with timers")
        .block_on(future)
}

/// The WebSocket panel's page side, over the engine bridge: sockets come from
/// the capture wrapper (`sockets_expression` installs it into the current
/// document when missing), sends run on the page's own socket. Both calls
/// block — the panel runs them off the main thread, as its host doc states.
struct PageSockets {
    browser: Arc<dyn rever_tools_api::tool::Browser>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct WrapperEntry {
    url: String,
    ready_state: u8,
}

impl WsHost for PageSockets {
    fn sockets(&self) -> Result<Vec<LiveSocket>, String> {
        let value = block_on_timers(
            self.browser
                .evaluate(&rever_tools_traffic::websocket::sockets_expression()),
        )?;
        let json = value
            .as_str()
            .ok_or_else(|| "the page did not answer the socket list".to_owned())?;
        let entries: Vec<WrapperEntry> = serde_json::from_str(json)
            .map_err(|error| format!("unreadable socket list: {error}"))?;
        Ok(entries
            .into_iter()
            .map(|entry| LiveSocket {
                url: entry.url,
                ready_state: entry.ready_state,
                frame: "page".to_owned(),
            })
            .collect())
    }

    fn send(&self, request: SendRequest) -> SendOutcome {
        // The user presses Send. An agent may have worked in this page.
        let tabs = block_on_timers(self.browser.tabs()).unwrap_or_default();
        if let Some(tab) = tabs.iter().find(|tab| tab.active) {
            rever_scope::fence::user_acts(tab.id);
        }
        let expression = rever_tools_traffic::websocket::send_by_url_expression(
            &request.url,
            &request.payload,
            request.as_binary,
            request.reconnect,
        );
        let answer = block_on_timers(self.browser.evaluate(&expression));
        match answer {
            Ok(serde_json::Value::String(word)) if word == "ok" => SendOutcome {
                ok: true,
                ..SendOutcome::default()
            },
            Ok(serde_json::Value::String(word)) if word == "reopened" => SendOutcome {
                ok: true,
                reconnected: true,
                ..SendOutcome::default()
            },
            Ok(serde_json::Value::String(word)) => SendOutcome {
                ok: false,
                error: Some(word),
                ..SendOutcome::default()
            },
            Ok(other) => SendOutcome {
                ok: false,
                error: Some(other.to_string()),
                ..SendOutcome::default()
            },
            Err(error) => SendOutcome {
                ok: false,
                error: Some(error),
                ..SendOutcome::default()
            },
        }
    }
}

/// A Servo script result in the shape of a CDP `Runtime.evaluate` reply, which is what
/// the console panel formats. Servo sends no object preview: objects and arrays print
/// as their JSON text.
pub(crate) fn eval_reply(value: &JSValue) -> Result<EvalReply, String> {
    let plain = bridge::js_to_json(value);
    let result = match value {
        JSValue::Undefined => json!({ "type": "undefined" }),
        JSValue::Null => json!({ "type": "object", "subtype": "null", "value": null }),
        JSValue::Boolean(_) => json!({ "type": "boolean", "value": plain }),
        // JSON has no NaN or Infinity; CDP names them in `unserializableValue`.
        JSValue::Number(n) if !n.is_finite() => {
            let name = if n.is_nan() {
                "NaN"
            } else if *n > 0.0 {
                "Infinity"
            } else {
                "-Infinity"
            };
            json!({ "type": "number", "unserializableValue": name })
        }
        JSValue::Number(_) => json!({ "type": "number", "value": plain }),
        JSValue::String(_) => json!({ "type": "string", "value": plain }),
        _ => json!({ "type": "object", "description": plain.to_string() }),
    };
    serde_json::from_value(json!({ "result": result })).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use rever_formats::console_format::format_eval_result;
    use rever_ui_history::storage::Storage as _;

    use super::*;

    fn printed(value: JSValue) -> String {
        let output = format_eval_result(&eval_reply(&value).unwrap());
        assert!(!output.is_error);
        output.text
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("rever-panels-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A `tell` that writes down what the user is told.
    fn notices() -> (Tell, Rc<RefCell<Vec<PageEvent>>>) {
        let told = Rc::new(RefCell::new(Vec::new()));
        let list = told.clone();
        (Rc::new(move |event| list.borrow_mut().push(event)), told)
    }

    #[test]
    fn the_user_hears_once_of_an_unreadable_file_and_once_of_saves_that_fail() {
        let dir = scratch("told");
        let file = dir.join(STORAGE_FILE);
        std::fs::write(&file, "{\"rev:tabs\":").unwrap();
        let (tell, told) = notices();
        let storage = Watched::new(FileStorage::open(&file), UserFile::Settings, tell);
        assert!(told.borrow().is_empty());
        storage.set("a", "1").unwrap();
        storage.set("a", "2").unwrap();
        let first = told.take();
        let [PageEvent::Unreadable { what, file: aside }] = first.as_slice() else {
            panic!("{first:?}");
        };
        assert_eq!(*what, UserFile::Settings);
        assert_eq!(
            std::fs::read_to_string(dir.join(aside)).unwrap(),
            "{\"rev:tabs\":"
        );

        for _ in 0..2 {
            // Nothing can be written where the folder was.
            std::fs::remove_dir_all(&dir).unwrap();
            std::fs::write(&dir, "").unwrap();
            assert!(storage.set("a", "3").is_err());
            assert!(storage.remove("a").is_err());
            let failed = told.take();
            assert!(
                matches!(failed.as_slice(), [PageEvent::NotSaved { .. }]),
                "{failed:?}"
            );
            // It works again, and the next failure is news.
            std::fs::remove_file(&dir).unwrap();
            storage.set("a", "4").unwrap();
            assert!(told.borrow().is_empty());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The stores of a run in `dir`, and the files of its settings and of the shelf's site.
    fn stores_in(dir: &std::path::Path, cx: &mut App) -> (Stores, [std::path::PathBuf; 2]) {
        let (tell, _) = notices();
        let (settings, shelf) = (dir.join(STORAGE_FILE), dir.join(CLIENT_SHELF_DIR));
        let storage = FileStorage::open(&settings);
        let storage = Rc::new(Watched::new(storage, UserFile::Settings, tell.clone()));
        let files = shelf_files(shelf.clone(), tell.clone());
        let stores = Stores::with(Arc::default(), storage, Some(files), tell, cx);
        (stores, [settings, shelf.join("https_api.test.json")])
    }

    /// A second of a page that counts in its title and polls its API, as a pump sees it.
    fn a_second(stores: &Stores, second: usize, cx: &mut App) {
        let title = format!("0:{second:02}");
        let call = rever_core::traffic::RequestPatch {
            request_id: title.clone(),
            url: Some("https://api.test/news".to_owned()),
            method: Some("GET".to_owned()),
            resource_type: Some("XHR".to_owned()),
            status: Some(200),
            ..Default::default()
        };
        stores.traffic.lock().unwrap().upsert(call, 1_000);
        stores.history.update(cx, |history, _| {
            history.push(rever_ui_history::history::NewHistoryEntry {
                tab_id: "t1".to_owned(),
                url: "https://a.test/".to_owned(),
                title: String::new(),
            });
            history.update_title("t1", "https://a.test/", &title);
        });
        stores.storage.set_later("rev:tabs", &title);
        let traffic = stores.traffic.clone();
        stores
            .client
            .update(cx, |client, _| client.ingest(&traffic, 5_000));
        stores.write_soon(false, cx);
    }

    /// The title and the calls that the files have.
    fn written([settings, site]: &[std::path::PathBuf; 2]) -> (Option<String>, String, u64) {
        let settings = FileStorage::open(settings);
        let history = settings.get("rev:history").unwrap_or_default();
        let site = std::fs::read(site).unwrap_or_default();
        let site: serde_json::Value = serde_json::from_slice(&site).unwrap_or_default();
        let calls = site["endpoints"][0]["calls"].as_u64();
        (settings.get("rev:tabs"), history, calls.unwrap_or_default())
    }

    #[gpui::test]
    fn a_page_that_changes_every_second_is_written_every_few(cx: &mut gpui::TestAppContext) {
        use std::os::unix::fs::MetadataExt;
        let dir = scratch("ticks");
        let (stores, files) = cx.update(|cx| stores_in(&dir, cx));
        let wait = |ms: u64, cx: &gpui::TestAppContext| {
            cx.executor().advance_clock(Duration::from_millis(ms));
            cx.run_until_parked();
        };
        // One page load: its address, its title, its tab and its call are one write.
        cx.update(|cx| a_second(&stores, 0, cx));
        assert!(files.iter().all(|file| !file.exists()));
        wait(300, cx);
        let (tab, history, calls) = written(&files);
        assert_eq!((tab.as_deref(), calls), (Some("0:00"), 1));
        assert!(history.contains("0:00"), "{history}");

        // Each write is a new file under the old name.
        let inode = |file: &std::path::PathBuf| std::fs::metadata(file).unwrap().ino();
        let mut writes = [0, 0];
        let mut last = files.each_ref().map(inode);
        for second in 1..=99 {
            cx.update(|cx| a_second(&stores, second, cx));
            for _ in 0..4 {
                wait(250, cx);
                for (at, file) in files.iter().enumerate() {
                    let now = inode(file);
                    writes[at] += usize::from(std::mem::replace(&mut last[at], now) != now);
                }
            }
        }
        eprintln!("99 seconds: {writes:?} writes of the settings and of the site");
        assert!(
            writes.iter().all(|writes| (30..=34).contains(writes)),
            "{writes:?}"
        );
        // It is quiet: the end is written, and nothing after it.
        wait(3_000, cx);
        let (tab, history, calls) = written(&files);
        assert_eq!((tab.as_deref(), calls), (Some("0:99"), 100));
        assert!(history.contains("0:99"), "{history}");
        let last = files.each_ref().map(inode);
        cx.update(|cx| stores.write_soon(false, cx));
        wait(60_000, cx);
        assert_eq!(files.each_ref().map(inode), last);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[gpui::test]
    fn the_end_of_every_scan_is_written_at_once_and_what_follows_it_later(
        cx: &mut gpui::TestAppContext,
    ) {
        let dir = scratch("scans");
        let (stores, files) = cx.update(|cx| stores_in(&dir, cx));
        for second in [1, 3] {
            cx.update(|cx| stores.write_soon(true, cx));
            // This one ends in a pump that has news.
            for second in [second, second + 1] {
                cx.update(|cx| a_second(&stores, second, cx));
            }
            let (tab, history, calls) = written(&files);
            let title = format!("0:0{second}");
            assert_eq!((tab, calls), (Some(title.clone()), second as u64));
            assert!(history.contains(&title), "{history}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Nothing can be written for a while, as on a full disk.
    #[gpui::test]
    fn what_could_not_be_written_is_written_later(cx: &mut gpui::TestAppContext) {
        let dir = scratch("later");
        let (stores, files) = cx.update(|cx| stores_in(&dir, cx));
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::write(&dir, "").unwrap();
        cx.update(|cx| a_second(&stores, 1, cx));
        cx.executor().advance_clock(Duration::from_secs(10));
        cx.run_until_parked();
        std::fs::remove_file(&dir).unwrap();
        // No page does anything any more.
        cx.quit();
        let (tab, history, calls) = written(&files);
        assert_eq!((tab.as_deref(), calls), (Some("0:01"), 1));
        assert!(history.contains("0:01"), "{history}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[gpui::test]
    fn what_waits_is_written_when_the_app_ends(cx: &mut gpui::TestAppContext) {
        let dir = scratch("ends");
        let (stores, files) = cx.update(|cx| stores_in(&dir, cx));
        cx.update(|cx| a_second(&stores, 7, cx));
        assert!(files.iter().all(|file| !file.exists()));
        // As when the window closed and took the browser with it.
        drop(stores);
        cx.run_until_parked();
        cx.quit();
        let (tab, history, calls) = written(&files);
        assert_eq!((tab.as_deref(), calls), (Some("0:07"), 1));
        assert!(history.contains("0:07"), "{history}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The settings hold the scope too, so without the file nobody knows whether there was one.
    #[test]
    fn a_scope_lost_with_the_settings_file_is_unread_at_each_start_until_the_user_saves_one() {
        use crate::page_settings::{SCOPE_KEY, saved_scope};
        use rever_scope::scope_rules::ScopeRules;
        let dir = scratch("lost-scope");
        let file = dir.join(STORAGE_FILE);
        let start = || {
            let (tell, told) = notices();
            (
                Watched::new(FileStorage::open(&file), UserFile::Settings, tell),
                told,
            )
        };
        assert_eq!(saved_scope(&start().0), None);
        std::fs::write(&file, "{\"rev:tabs\":\"[]\",\"rev:size\":1}").unwrap();
        let (storage, told) = start();
        // Something else is saved before the scope is asked for.
        storage.set("rev:tabs", "[1]").unwrap();
        let unread = |scope: Option<(ScopeRules, bool)>| {
            scope.is_some_and(|(rules, whole)| !whole && rules.unread().is_some())
        };
        assert!(unread(saved_scope(&storage)));
        assert_eq!(told.borrow().len(), 1);
        let (storage, told) = start();
        assert!(unread(saved_scope(&storage)));
        // There is nothing to keep of it.
        assert_eq!(storage.get("rever.scope.unread-1"), None);
        let empty = r#"{"include":[],"exclude":[]}"#;
        storage.set(SCOPE_KEY, empty).unwrap();
        for storage in [storage, start().0] {
            assert_eq!(saved_scope(&storage), Some((Default::default(), true)));
        }
        assert!(told.borrow().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The panel and the tools of an agent change one file by turns.
    #[test]
    fn a_workflow_that_cannot_be_read_stays_in_the_file_and_the_file_keeps_its_name() {
        let entry = json!({
            "id": "a", "kind": "macro", "name": "m", "data": {}, "createdAt": 1, "updatedAt": 1
        });
        let newer = json!({ "id": 5, "kind": "graph", "name": "Night run" });
        let dir = scratch("kept-workflow");
        let path = dir.join("workflows.json");
        let file = json!({ "state": { "workflows": [entry, newer] }, "version": 0 });
        std::fs::write(&path, file.to_string()).unwrap();
        let (tell, told) = notices();
        let file = WorkflowsFile {
            path: path.clone(),
            earlier: Rc::new(MemoryStorage::new()),
            unreadable: Cell::default(),
            set_aside: RefCell::default(),
        };
        let storage = Rc::new(Watched::new(file, UserFile::Workflows, tell));
        let mut store = WorkflowsStore::new(storage);
        assert_eq!(store.unread(), ["Night run"]);
        store.remove("a").unwrap();

        let agent = rever_tools_api::tool::ToolContext::new(
            Arc::default(),
            Arc::new(rever_tools_api::tool::NoBrowser),
            dir.clone(),
        );
        let saved = json!({ "name": "agent's", "steps": [] });
        rever_tools_automation::store::ask(&agent, "macro:create", saved).unwrap();
        store.reload();
        assert_eq!(store.workflows().len(), 1);
        assert_eq!(store.unread(), ["Night run"]);
        let text = std::fs::read_to_string(&path).unwrap();
        let list = &serde_json::from_str::<serde_json::Value>(&text).unwrap()["state"]["workflows"];
        assert_eq!(list[0], newer);
        assert!(told.take().is_empty());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    // The panel once wrote its list over a file it could not read, or not all of.
    #[test]
    fn an_unreadable_workflow_file_gets_another_name_before_the_first_save() {
        use std::os::unix::fs::PermissionsExt;
        let entry = json!({
            "id": "a", "kind": "macro", "name": "m", "data": {}, "createdAt": 1, "updatedAt": 1
        });
        let list = |entries: serde_json::Value, version: u32| {
            json!({ "state": { "workflows": entries }, "version": version }).to_string()
        };
        for (broken, listed, mode) in [
            ("{\"state\":".to_owned(), 0, 0o644),
            (list(json!([entry]), 1), 0, 0o644),
            // It cannot be opened when the panel reads it, and is fine at the save.
            (list(json!([entry]), 0), 0, 0o000),
        ] {
            let dir = scratch("workflows");
            let path = dir.join("workflows.json");
            let rights = |mode| {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            };
            std::fs::write(&path, &broken).unwrap();
            rights(mode);
            let file = WorkflowsFile {
                path: path.clone(),
                earlier: Rc::new(MemoryStorage::new()),
                unreadable: Cell::default(),
                set_aside: RefCell::default(),
            };
            let (tell, told) = notices();
            let storage = Rc::new(Watched::new(file, UserFile::Workflows, tell));
            let mut store = WorkflowsStore::new(storage);
            rights(0o644);
            assert_eq!(store.workflows().len(), listed);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), broken);

            for _ in 0..2 {
                store.remove("no such workflow").unwrap();
            }
            let told = told.take();
            let [PageEvent::Unreadable { what, file: aside }] = told.as_slice() else {
                panic!("{told:?}");
            };
            assert_eq!(*what, UserFile::Workflows);
            assert_eq!(std::fs::read_to_string(dir.join(aside)).unwrap(), broken);
            let saved = rever_tools_automation::store::load(&path).unwrap();
            assert_eq!(saved.len(), listed);
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    // The list of an earlier version is in the settings. An agent's first workflow made the
    // file without it, and the panel then listed the agent's alone.
    #[test]
    fn earlier_workflows_stay_when_an_agent_saves_the_first_one() {
        use rever_tools_automation::store::{WORKFLOWS_FILE, ask, load};
        use rever_ui_workflows::core::store::STORAGE_KEY;
        let dir = std::env::temp_dir().join(format!("rever-earlier-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(WORKFLOWS_FILE);
        let earlier = Rc::new(MemoryStorage::new());
        let list = r#"{"state":{"workflows":[{"id":"w1","kind":"macro","name":"mine","steps":[],"createdAt":1,"updatedAt":1}]},"version":0}"#;
        earlier.set(STORAGE_KEY, list).unwrap();
        let open = || {
            WorkflowsStore::new(Rc::new(WorkflowsFile {
                path: path.clone(),
                earlier: earlier.clone(),
                unreadable: Cell::default(),
                set_aside: RefCell::default(),
            }))
        };
        assert_eq!(open().workflows().len(), 1);

        let agent = rever_tools_api::tool::ToolContext::new(
            Arc::default(),
            Arc::new(rever_tools_api::tool::NoBrowser),
            dir.clone(),
        );
        let saved = json!({ "name": "agent's", "steps": [{ "tool": "browser_reload" }] });
        ask(&agent, "macro:create", saved).unwrap();
        let names: Vec<String> = load(&path).unwrap().into_iter().map(|w| w.name).collect();
        assert_eq!(names, ["agent's", "mine"]);
        assert_eq!(open().workflows().len(), 2);

        // A list the user emptied is not filled again.
        std::fs::write(&path, r#"{"state":{"workflows":[]},"version":0}"#).unwrap();
        assert!(open().workflows().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_user_hears_of_verified_hosts_and_saved_requests_that_could_not_be_read() {
        use rever_scope::owned::{OwnedHostStore, VerifyMethod};
        // The verified hosts of the process are cleared at the end.
        let _hosts = crate::scan::own_hosts_for_test(&[]);
        let dir = scratch("hosts-and-requests");
        let (tell, told) = notices();
        let heard = |what: UserFile, name: &str| {
            let told = told.take();
            let [PageEvent::Unreadable { what: said, file }] = told.as_slice() else {
                panic!("{told:?}");
            };
            assert_eq!(*said, what);
            assert!(file.starts_with(name), "{file}");
            assert_eq!(std::fs::read_to_string(dir.join(file)).unwrap(), "{ not");
        };

        std::fs::write(dir.join("trusted-hosts.json"), "{ not").unwrap();
        let hosts = OwnedHostStore::new(&dir);
        let changed = hosts.add("own.test", VerifyMethod::WellKnown, 1);
        tell_hosts(&tell, &hosts, changed);
        heard(UserFile::Hosts, "trusted-hosts.json.broken-");
        tell_hosts(&tell, &hosts, hosts.remove("own.test"));
        // At a start: only the one that finds the file tells it.
        std::fs::write(dir.join("trusted-hosts.json"), "{ not").unwrap();
        let hosts = OwnedHostStore::new(&dir);
        tell_hosts(&tell, &hosts, hosts.load_into_fence());
        heard(UserFile::Hosts, "trusted-hosts.json.broken-");
        let hosts = OwnedHostStore::new(&dir);
        tell_hosts(&tell, &hosts, hosts.load_into_fence());
        assert!(told.borrow().is_empty());
        tell_hosts::<()>(&tell, &hosts, Err(std::io::Error::other("disk full")));
        assert!(matches!(
            told.take().as_slice(),
            [PageEvent::NotSaved { .. }]
        ));

        std::fs::write(dir.join("https_a.test.json"), "{ not").unwrap();
        let files = shelf_files(dir.clone(), tell);
        let mut shelf = ClientStore::new(Some(files));
        let request = rever_cli_spec::shelf::ShelfRequest {
            url: "https://a.test/x".to_owned(),
            method: "GET".to_owned(),
            headers: Default::default(),
            body: None,
            body_base64: false,
        };
        shelf.save_request(request.clone(), 1).unwrap();
        heard(UserFile::Requests, "https_a.test.json.broken-");
        shelf.save_request(request, 2).unwrap();
        assert!(told.take().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn script_results_print_to_console_like_chrome() {
        assert_eq!(printed(JSValue::Undefined), "undefined");
        assert_eq!(printed(JSValue::Null), "null");
        assert_eq!(printed(JSValue::Boolean(true)), "true");
        assert_eq!(printed(JSValue::Number(42.0)), "42");
        assert_eq!(printed(JSValue::Number(1.5)), "1.5");
        assert_eq!(printed(JSValue::String("zz".into())), "\"zz\"");
    }

    #[test]
    fn non_finite_numbers_print_by_name() {
        assert_eq!(printed(JSValue::Number(f64::NAN)), "NaN");
        assert_eq!(printed(JSValue::Number(f64::INFINITY)), "Infinity");
        assert_eq!(printed(JSValue::Number(f64::NEG_INFINITY)), "-Infinity");
    }

    #[test]
    fn objects_and_arrays_print_as_json_strings() {
        let list = JSValue::Array(vec![JSValue::Number(1.0), JSValue::String("a".into())]);
        assert_eq!(printed(list), "[1,\"a\"]");
        let object = JSValue::Object([("k".to_owned(), JSValue::Boolean(false))].into());
        assert_eq!(printed(object), "{\"k\":false}");
    }

    /// A browser whose evaluate always answers one canned JSON value.
    struct SocketsBrowser(serde_json::Value);

    impl rever_tools_api::tool::Browser for SocketsBrowser {
        fn evaluate<'a>(
            &'a self,
            _: &'a str,
        ) -> rever_tools_api::tool::BoxFuture<'a, Result<serde_json::Value, String>> {
            let answer = self.0.clone();
            Box::pin(async move { Ok(answer) })
        }
    }

    #[test]
    fn page_socket_host_parses_wrapper_list_and_maps_send_reply() {
        let host = PageSockets {
            browser: Arc::new(SocketsBrowser(serde_json::Value::String(
                r#"[{"id":0,"url":"ws://a.test/ws","readyState":1,"openedAt":1,"protocols":null}]"#
                    .into(),
            ))),
        };
        let sockets = host.sockets().unwrap();
        assert_eq!(
            (
                sockets[0].url.as_str(),
                sockets[0].ready_state,
                sockets[0].frame.as_str()
            ),
            ("ws://a.test/ws", 1, "page")
        );

        let ok = PageSockets {
            browser: Arc::new(SocketsBrowser(serde_json::Value::String("ok".into()))),
        };
        assert!(
            ok.send(SendRequest {
                url: "ws://a.test/ws".into(),
                payload: "p".into(),
                as_binary: false,
                reconnect: false
            })
            .ok
        );
        let reopened = PageSockets {
            browser: Arc::new(SocketsBrowser(serde_json::Value::String("reopened".into()))),
        };
        assert!(
            reopened
                .send(SendRequest {
                    url: "ws://a.test/ws".into(),
                    payload: "p".into(),
                    as_binary: false,
                    reconnect: true
                })
                .reconnected
        );
        let failed = PageSockets {
            browser: Arc::new(SocketsBrowser(serde_json::Value::String(
                "not-open:3".into(),
            ))),
        };
        let outcome = failed.send(SendRequest {
            url: "ws://a.test/ws".into(),
            payload: "p".into(),
            as_binary: false,
            reconnect: false,
        });
        assert!(!outcome.ok && outcome.error.as_deref() == Some("not-open:3"));
    }

    #[test]
    fn native_response_keeps_every_value_of_a_repeated_header() {
        let response = native_response(rever_tools_http::SendOutcome {
            status: 200,
            headers: vec![
                ("set-cookie".to_owned(), "a=1".to_owned()),
                ("content-type".to_owned(), "application/json".to_owned()),
                ("set-cookie".to_owned(), "b=2".to_owned()),
            ],
            body: "{\"ok\":true}".to_owned(),
            elapsed_ms: 12,
            ..rever_tools_http::SendOutcome::default()
        });
        assert_eq!(
            (
                response.status,
                response.headers.get("set-cookie"),
                response.headers.get("content-type"),
                response.body_byte_length,
                response.time_ms,
            ),
            (200, Some("a=1\nb=2"), Some("application/json"), 11, 12)
        );
    }

    #[test]
    fn native_response_of_a_fenced_send_says_why() {
        let response = native_response(rever_tools_http::SendOutcome {
            status: 204,
            error: Some("fence active: request recorded, not sent".to_owned()),
            ..rever_tools_http::SendOutcome::default()
        });
        assert_eq!(
            (response.status, response.error.as_deref()),
            (204, Some("fence active: request recorded, not sent"))
        );
    }

    /// Tabs whose pages answer every `fetch` with a 200, and the numbers of the ones asked.
    struct Tabs {
        open: Vec<TabInfo>,
        asked: Arc<Mutex<Vec<u32>>>,
        /// The scripts that come before there is a document.
        waking: Arc<Mutex<u32>>,
        /// The tab this handle is of.
        number: u32,
    }

    impl rever_tools_api::tool::Browser for Tabs {
        fn tabs(&self) -> rever_tools_api::tool::BoxFuture<'_, Result<Vec<TabInfo>, String>> {
            let open = self.open.clone();
            Box::pin(async move { Ok(open) })
        }

        fn for_tab_number(&self, number: u32) -> Option<Arc<dyn rever_tools_api::tool::Browser>> {
            Some(Arc::new(Self {
                open: self.open.clone(),
                asked: self.asked.clone(),
                waking: self.waking.clone(),
                number,
            }))
        }

        fn evaluate<'a>(
            &'a self,
            script: &'a str,
        ) -> rever_tools_api::tool::BoxFuture<'a, Result<serde_json::Value, String>> {
            if script.contains("fetch(") {
                self.asked.lock().unwrap().push(self.number);
                // What the hook does when a rule holds the address of a redirect.
                let (first, next) = ("https://a.test/moved", "https://b.test/x?key=made-up");
                let id = self.open.first().map(|tab| tab.id);
                rever_scope::scope::stops_page_fetch(id, first, next, true);
            }
            let mut waking = self.waking.lock().unwrap();
            let answer = if *waking > 0 {
                *waking -= 1;
                Err("DocumentNotFound".to_owned())
            } else {
                Ok(json!({ "status": 200 }))
            };
            Box::pin(async move { answer })
        }
    }

    /// Tab 3 sent the request. The tab in front is another one.
    #[test]
    fn a_replay_goes_from_the_tab_of_its_request_or_from_one_of_the_same_origin() {
        let tab = |number: u32, url: &str, active: bool| TabInfo {
            number,
            url: url.to_owned(),
            active,
            ..TabInfo::default()
        };
        let sent = |open: Vec<TabInfo>, source: Option<&Source>| {
            let asked = Arc::new(Mutex::new(Vec::new()));
            let bridge = RepeaterBridge {
                browser: Arc::new(Tabs {
                    open,
                    asked: asked.clone(),
                    waking: Arc::default(),
                    number: 0,
                }),
            };
            let spec = RepeaterRequestSpec {
                url: "https://api.a.test/orders".into(),
                method: "GET".into(),
                // What stands in the editor is not sent and decides nothing.
                headers: [("Origin", "https://b.test")].into_iter().collect(),
                ..Default::default()
            };
            let from = bridge.send_raw(spec, source);
            let asked = asked.lock().unwrap().clone();
            (from.map(|answer| answer.sent_from), asked)
        };
        let other = || tab(5, "https://b.test/", true);
        let source = Source {
            tab: Some(3),
            page: Some("https://www.a.test".to_owned()),
        };
        let source = Some(&source);

        let open = vec![tab(3, "https://www.a.test/cart", false), other()];
        assert_eq!(
            sent(open, source),
            (Ok(Some("t3 www.a.test".to_owned())), vec![3])
        );
        // It went on to another site: the tab in front, when that shows the page's origin or
        // the request's own.
        let moved = || tab(3, "https://news.test/", false);
        for front in ["https://www.a.test/", "https://api.a.test/docs"] {
            for open in [
                vec![tab(7, front, true)],
                vec![moved(), tab(7, front, true)],
            ] {
                let (from, asked) = sent(open, source);
                assert!(from.is_ok() && asked == [7], "{front}: {from:?}");
            }
        }
        // Else another one of the user, and none of an agent or of a scan.
        let behind = |number| tab(number, "https://www.a.test/", false);
        let of_agent = TabInfo {
            opened_by: TabOwner::Agent,
            ..behind(8)
        };
        let of_scan = TabInfo {
            in_scan: true,
            ..behind(9)
        };
        let open = vec![moved(), other(), of_agent, of_scan];
        let (from, asked) = sent([open.clone(), vec![behind(7)]].concat(), source);
        assert!(from.is_ok() && asked == [7], "{from:?}");
        assert_eq!(
            sent(open, source),
            (
                Err("tab t3, which sent this request, shows https://news.test now, and no tab of yours shows https://www.a.test or https://api.a.test. Open https://www.a.test and send again.".to_owned()),
                Vec::new()
            )
        );
        let (from, _) = sent(vec![other()], source);
        assert!(
            from.unwrap_err()
                .starts_with("tab t3, which sent this request, is closed, ")
        );
        // From a HAR file: nobody knows the tab.
        let (from, asked) = sent(vec![other()], Some(&Source::default()));
        assert_eq!(
            from,
            Err("Rever knows no open tab that sent this request, and no tab of yours shows https://api.a.test. Open https://api.a.test and send again.".to_owned())
        );
        assert!(asked.is_empty());
    }

    #[test]
    fn a_typed_request_goes_from_the_tab_in_front_whatever_it_shows() {
        for (url, named) in [
            ("https://www.a.test/", "t5 www.a.test"),
            ("about:blank", "t5"),
        ] {
            let tab = |number: u32, url: &str, active: bool| TabInfo {
                number,
                url: url.to_owned(),
                active,
                ..TabInfo::default()
            };
            let asked = Arc::new(Mutex::new(Vec::new()));
            let replay = PageReplay {
                browser: Arc::new(Tabs {
                    open: vec![tab(3, "https://api.b.test/", false), tab(5, url, true)],
                    asked: asked.clone(),
                    waking: Arc::default(),
                    number: 0,
                }),
                source: None,
                by_hand: true,
            };
            let typed = rever_tools_http::RequestSpec {
                url: "https://api.b.test/login".to_owned(),
                method: "POST".to_owned(),
                ..Default::default()
            };
            let answer = replay.send(typed).unwrap();
            assert_eq!(answer.sent_from.as_deref(), Some(named));
            assert_eq!(*asked.lock().unwrap(), [5]);
        }
    }

    #[test]
    fn a_replay_waits_for_the_document_of_a_tab_that_slept_and_goes_once() {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let waking = Arc::new(Mutex::new(2));
        let replay = PageReplay {
            browser: Arc::new(Tabs {
                open: vec![TabInfo {
                    number: 3,
                    url: "https://a.test/".to_owned(),
                    ..TabInfo::default()
                }],
                asked: asked.clone(),
                waking: waking.clone(),
                number: 0,
            }),
            source: Some(Source {
                tab: Some(3),
                page: None,
            }),
            by_hand: true,
        };
        let order = rever_tools_http::RequestSpec {
            url: "https://a.test/orders".to_owned(),
            method: "POST".to_owned(),
            ..Default::default()
        };
        assert_eq!(replay.send(order).map(|answer| answer.status), Ok(200));
        assert_eq!(*asked.lock().unwrap(), [3]);
        assert_eq!(*waking.lock().unwrap(), 0);
    }

    #[test]
    fn a_redirect_that_was_held_is_said_and_is_no_empty_answer() {
        let _serial = crate::intercept::fence_serial();
        let replay = PageReplay {
            browser: Arc::new(Tabs {
                open: vec![TabInfo {
                    id: 900_072,
                    number: 3,
                    url: "https://a.test/".to_owned(),
                    active: true,
                    ..TabInfo::default()
                }],
                asked: Arc::default(),
                waking: Arc::default(),
                number: 0,
            }),
            source: None,
            by_hand: true,
        };
        let sent = |url: &str| {
            let answer = replay.send(rever_tools_http::RequestSpec {
                url: url.to_owned(),
                method: "GET".to_owned(),
                ..Default::default()
            });
            answer.map(|answer| (answer.status, answer.error)).unwrap()
        };
        assert_eq!(sent("https://a.test/here"), (200, None));
        let said = "The site redirects to https://b.test/x, and that was not followed.";
        assert_eq!(sent("https://a.test/moved"), (0, Some(said.to_owned())));
    }

    #[test]
    fn the_page_of_a_request_is_named_by_its_own_headers_but_for_a_page_load() {
        let row = |kind: &str, headers: &[(&str, &str)]| StoredRequest {
            resource_type: kind.to_owned(),
            request_headers: Some(
                headers
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
            ),
            ..StoredRequest::default()
        };
        let referer = ("referer", "https://www.a.test/cart?x=1");
        let page = Some("https://www.a.test".to_owned());
        assert_eq!(page_of(&row("Fetch", &[referer])), page);
        assert_eq!(
            page_of(&row("XHR", &[referer, ("Origin", "https://b.test")])).as_deref(),
            Some("https://b.test")
        );
        // A page without an origin of its own says `null`.
        assert_eq!(page_of(&row("Fetch", &[("Origin", "null")])), None);
        assert_eq!(page_of(&row("Document", &[referer])), None);
    }

    #[test]
    fn the_client_says_which_header_it_cannot_send() {
        let spec = |name: &str| RepeaterRequestSpec {
            url: "http://127.0.0.1:9/".into(),
            method: "GET".into(),
            headers: [(name, "abc")].into_iter().collect(),
            ..Default::default()
        };
        let refused = NativeSender.send_raw(spec("X Session"), None);
        assert!(
            refused
                .unwrap_err()
                .contains("\"X Session\" cannot be sent")
        );
    }

    #[test]
    fn the_repeater_marks_what_the_browser_sets_and_the_client_what_its_transport_does() {
        let bridge = RepeaterBridge {
            browser: Arc::new(SocketsBrowser(serde_json::Value::Null)),
        };
        let marked = |sender: &dyn RepeaterSender| -> Vec<&'static str> {
            [
                "Cookie",
                "Origin",
                "Referer",
                "User-Agent",
                "Host",
                "Accept",
            ]
            .into_iter()
            .filter(|name| !sender.sends_header(name))
            .collect()
        };
        assert_eq!(
            marked(&bridge),
            ["Cookie", "Origin", "Referer", "User-Agent", "Host"]
        );
        assert_eq!(marked(&NativeSender), ["Host"]);
        assert!(bridge.is_page() && !NativeSender.is_page());
    }

    #[test]
    fn client_shelf_editor_hides_only_headers_the_transport_writes() {
        let shown: Vec<&str> = ["Host", "Content-Length", "Cookie", "Origin", "sec-ch-ua"]
            .into_iter()
            .filter(|name| NativeSender.sends_header(name))
            .collect();
        assert_eq!(shown, ["Cookie", "Origin", "sec-ch-ua"]);
    }

    #[test]
    fn hide_static_ignores_an_old_off_and_keeps_a_new_choice() {
        let storage = MemoryStorage::new();
        assert!(hides_static(&storage));
        // Saved by a build whose switch started off.
        storage.set("rev:apimap-hide-static", "0").unwrap();
        assert!(hides_static(&storage));
        storage.set(APIMAP_HIDE_STATIC, "0").unwrap();
        assert!(!hides_static(&storage));
        storage.set(APIMAP_HIDE_STATIC, "1").unwrap();
        assert!(hides_static(&storage));
    }

    #[test]
    fn history_storage_writes_to_and_reads_from_app_storage() {
        let shared: Rc<dyn Storage> = Rc::new(MemoryStorage::new());
        let mut adapter = HistoryStorage(shared.clone());
        assert_eq!(adapter.get("rev:history"), None);
        adapter.set("rev:history", "{}");
        assert_eq!(shared.get("rev:history").as_deref(), Some("{}"));
        assert_eq!(adapter.get("rev:history").as_deref(), Some("{}"));
    }

    #[test]
    fn run_without_saving_opens_no_file() {
        // 메모리 저장소는 쓴 값을 돌려주고, 데이터 폴더에는 아무것도 남기지 않는다.
        let storage = open_storage(false, Rc::new(|_| {}));
        save(storage.as_ref(), "k", "v");
        assert_eq!(storage.get("k").as_deref(), Some("v"));
    }
}
