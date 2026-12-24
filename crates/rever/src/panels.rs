//! The panel crates' views and stores as this app holds them, and what they ask of
//! the app: storage, script evaluation in the page, the egress IP, the page's sockets.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use gpui::{App, ClipboardItem, Context, Entity, Task, prelude::*};
use rever_core::address::address_or_search;
use rever_core::traffic::{StoredRequest, TrafficStore};
use rever_formats::console_format::EvalReply;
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
use rever_ui_repeater::{RepeaterRequestSpec, RepeaterResponse, RepeaterStore};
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
        save(self.0.as_ref(), key, value);
    }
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
}

impl Stores {
    /// `persist` false keeps history, bookmarks, settings and the Client shelf in
    /// memory only.
    pub fn new(traffic: Arc<Mutex<TrafficStore>>, persist: bool, tell: Tell, cx: &mut App) -> Self {
        let storage = open_storage(persist, tell.clone());
        let boxed = || Box::new(HistoryStorage(storage.clone()));
        let shelf_files = persist.then(|| ShelfFiles::new(data_dir().join(CLIENT_SHELF_DIR)));
        Self {
            traffic,
            traffic_state: cx.new(|_| TrafficState::default()),
            history: cx.new(|_| HistoryStore::new(boxed())),
            bookmarks: cx.new(|_| BookmarksStore::new(boxed())),
            storage: storage.clone(),
            tell,
            client: cx.new(|_| ClientStore::new(shelf_files)),
            client_editor: cx.new(|_| RepeaterStore::new()),
        }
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
    /// Kept so "send to repeater" can load a request the panel then syncs from.
    pub repeater_store: Entity<RepeaterStore>,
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
        let redteam_target = cx.new(|cx| {
            TextInput::new(crate::app::SCAN_TAB_LANG.t("scan.bar.placeholder"), cx).ellipsis()
        });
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
        let repeater_store = cx.new(|_| RepeaterStore::new());
        let repeater = {
            let sender = Arc::new(RepeaterBridge {
                browser: browser.clone(),
            });
            cx.new(|cx| RepeaterPanel::new(repeater_store.clone(), sender, lang, theme_mode, cx))
        };
        let wsrepeater = cx.new(|cx| {
            WsRepeaterPanel::new(stores.traffic.clone(), page_sockets, lang, theme_mode, cx)
        });
        let client = {
            let (shelf, editor) = (stores.client.clone(), stores.client_editor.clone());
            let traffic = stores.traffic.clone();
            cx.new(|cx| {
                let host = Arc::new(NativeSender);
                // English only in both languages (owner rule), as the Red Team terminal.
                ClientPanel::new(shelf, editor, traffic, host, Lang::En, theme_mode, cx)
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
            repeater_store,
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
    /// The panel lists what it can read. The file held more than that when it read it.
    unreadable: Cell<bool>,
    /// The name an unreadable file got, until the user was told.
    set_aside: RefCell<Option<String>>,
}

impl rever_ui_state::Storage for WorkflowsFile {
    fn get(&self, key: &str) -> Option<String> {
        let read = rever_tools_automation::store::load(&self.path);
        self.unreadable.set(read.is_err());
        std::fs::read_to_string(&self.path)
            .ok()
            .or_else(|| self.earlier.get(key))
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
            runtime.block_on(run_workflow(&context, &steps, &mut report, &options))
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
            runtime.block_on(executor::run_pipeline(&context, &nodes, &mut report));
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

/// The repeater panel's sender: replays a request through the active tab's
/// `fetch` (the same engine path as the `repeater_send` tool), so it carries the
/// page's cookies/TLS. `send_raw` runs on a background thread, so blocking on
/// the bridge future is fine.
struct RepeaterBridge {
    browser: Arc<dyn rever_tools_api::tool::Browser>,
}

impl RepeaterSender for RepeaterBridge {
    fn send_raw(&self, spec: RepeaterRequestSpec) -> Result<RepeaterResponse, String> {
        let request = rever_tools_http::RequestSpec {
            url: spec.url,
            method: spec.method,
            headers: spec.headers.entries().iter().cloned().collect(),
            body: spec.body,
        };
        PageReplay {
            browser: self.browser.clone(),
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
    fn send_raw(&self, spec: RepeaterRequestSpec) -> Result<RepeaterResponse, String> {
        let request = rever_tools_http::replay_spec(
            spec.url,
            &spec.method,
            spec.headers.entries().iter().cloned(),
            spec.body,
        );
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
    fn sends_header(&self, name: &str) -> bool {
        !rever_tools_http::client_owned(name)
    }
}

/// What the native send path answered, as the repeater's editor shows a response. A
/// send that was refused (scope), held (the fence) or failed says why in `error`.
fn native_response(outcome: rever_tools_http::SendOutcome) -> RepeaterResponse {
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
    }
}

/// Replays one request through the active tab's `fetch` (the Repeater's send
/// path), so it carries the page's cookies/TLS. Shared by the Repeater panel and
/// the Intruder (대량 전송) / Sequencer tools; `send` blocks, so callers run it off
/// the main thread. It does NOT check scope or the mass-send fence — the Intruder
/// gates each target with `rever_scope::fence::active_send_block` before calling.
pub(crate) struct PageReplay {
    pub(crate) browser: Arc<dyn rever_tools_api::tool::Browser>,
}

impl PageReplay {
    pub(crate) fn send(
        &self,
        spec: rever_tools_http::RequestSpec,
    ) -> Result<RepeaterResponse, String> {
        let request = rever_tools_http::RequestSpec {
            // Match & Replace URL rules rewrite the replayed target here, where the
            // app sets the URL itself; header rules ride the shared network editor.
            url: rever_scope::match_replace::rewrite_url(&spec.url),
            ..spec
        };
        let expression = rever_tools_http::repeater::build_eval_expression(&request);
        let value = block_on_timers(self.browser.evaluate(&expression))?;
        serde_json::from_value(value).map_err(|error| error.to_string())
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
            (list(json!([entry, { "id": 5 }]), 0), 1, 0o644),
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
            error: None,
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
