//! A press and an Enter key of an agent on real pages. In a tab it names they are events
//! of the page script, and there they have to do what the engine's own mouse and keyboard
//! do in the tab in front.

use std::io::{Read, Write};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use dpi::PhysicalSize;
use futures::StreamExt;
use rever_scope::fence::{self, OwnSiteScan};
use rever_tools_api::tool::{Browser, LoadState, ToolContext, ToolRegistry};
use rever_tools_api::utils::Content;
use rever_tools_browser::browser::{OUTDATED, TICKS};
use rever_tools_debug::intercept::{InterceptRule, InterceptState, Mode, Stage};
use serde_json::json;
use url::Url;

use crate::engine::tests::{Headless, ref_of};
use crate::engine::{EngineEvent, TabId};
use crate::page_loads::PageLoads;

/// Logs what a press and an Enter key send, by the id of the element, and sends the
/// page's writes. A `change` is counted apart: typed keys send it when the field loses the
/// focus and a script right after the text.
const HEAD: &str = "<!doctype html><title>Press</title><style>* { font: 16px sans-serif; }\
    .shut { display: none; }</style><script>window.log = []; window.changes = 0;\
    addEventListener('change', () => window.changes++, true);\
    for (const type of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click', 'focus',\
      'blur', 'focusin', 'focusout', 'keydown', 'keypress', 'keyup', 'submit'])\
      addEventListener(type, (e) => {\
        if (!type.startsWith('key') || e.key === 'Enter') log.push(`${type} ${e.target.id || 'page'}`);\
      }, true);\
    const byId = (id) => document.getElementById(id);\
    const write = (method, path) => fetch(path, { method, body: 'x' }).catch(() => {});\
    </script>";

/// A site on this computer that shows one page at `/` and keeps every other request.
struct Site {
    address: String,
    got: Arc<Mutex<Vec<String>>>,
}

impl Site {
    fn start(html: String) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}/", listener.local_addr().unwrap());
        let got = Arc::new(Mutex::new(Vec::new()));
        let seen = got.clone();
        std::thread::spawn(move || {
            // A thread each: Servo may open a connection it sends nothing on.
            for stream in listener.incoming().flatten() {
                let (html, seen) = (html.clone(), seen.clone());
                std::thread::spawn(move || answer(stream, &html, &seen));
            }
        });
        Self { address, got }
    }

    /// The requests so far beside the page, sorted: they come over several connections.
    fn got(&self) -> Vec<String> {
        let mut got = self.got.lock().unwrap().clone();
        got.sort();
        got
    }
}

fn answer(mut stream: std::net::TcpStream, html: &str, got: &Mutex<Vec<String>>) {
    let mut request = Vec::new();
    let mut part = [0; 4096];
    while !whole(&request) {
        match stream.read(&mut part) {
            Ok(read) if read > 0 => request.extend_from_slice(&part[..read]),
            _ => return,
        }
    }
    let text = String::from_utf8_lossy(&request);
    let line = text.lines().next().unwrap_or_default();
    let line = line.trim_end_matches(" HTTP/1.1").to_owned();
    let body = if line == "GET /" { html } else { "ok" };
    if !["GET /", "GET /favicon.ico"].contains(&line.as_str()) {
        got.lock().unwrap().push(line);
    }
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
        Connection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(format!("{head}{body}").as_bytes());
}

/// Whether the head of a request arrived and as much of its body as it names.
fn whole(request: &[u8]) -> bool {
    let text = String::from_utf8_lossy(request);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let head = head.to_ascii_lowercase();
    if head.contains("transfer-encoding: chunked") {
        return body.ends_with("0\r\n\r\n");
    }
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|length| length.trim().parse().ok())
        .unwrap_or(0);
    body.len() >= length
}

/// What an agent does to the element whose snapshot line holds a text.
#[derive(Clone, Copy)]
enum Step {
    Click(&'static str),
    Type(&'static str, &'static str),
    /// Text with `submit`.
    Enter(&'static str, &'static str),
    /// Text as one edit of the page.
    Insert(&'static str, &'static str),
    /// A click, once this script changed the page that the snapshot was of.
    Late(&'static str, &'static str),
}
use Step::{Click, Enter, Insert, Late, Type};

/// Which tab the agent drives.
#[derive(Clone, Copy, Debug, PartialEq)]
enum In {
    /// The one in front, with the engine's mouse and keyboard.
    Front,
    /// One it names, which is not painted: with the events of the page script.
    Named,
    /// The same, as a worker of a scan that explores.
    Worker,
}

/// Something for the thread that holds the engine to do.
type Ask = Box<dyn FnOnce(&mut Headless) + Send>;

/// Pages open at a time.
const ROOM: usize = 12;

/// How long the engine may take for anything a part waits for.
const LIMIT: Duration = Duration::from_secs(30);

/// The engine as the parts see it. They wait for their pages most of the time, so they run
/// side by side, each on a thread of its own, and the thread of the test serves them.
struct Pages {
    asks: mpsc::Sender<Ask>,
    loads: PageLoads,
    /// How many more may open now.
    room: (Mutex<usize>, Condvar),
}

impl Pages {
    fn ask<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Headless, mpsc::Sender<T>) + Send + 'static,
    ) -> T {
        let (answer, answered) = mpsc::channel();
        let ask = move |engine: &mut Headless| work(engine, answer);
        self.asks.send(Box::new(ask)).unwrap();
        answered.recv_timeout(LIMIT).expect("no answer")
    }

    /// A page that is loaded, with its frames, and painted.
    fn open(&self, address: &str, tab: In) -> Page<'_> {
        let (room, closed) = &self.room;
        let full = |room: &mut usize| *room == 0;
        *closed.wait_while(room.lock().unwrap(), full).unwrap() -= 1;
        let url = Url::parse(address).unwrap();
        let (id, key) = self.ask(move |headless, answer| {
            let engine = &mut headless.engine;
            let id = engine.open(url, PhysicalSize::new(600, 500)).unwrap();
            if tab == In::Worker {
                let roots = rever_inject::closed_roots::CLOSED_ROOTS;
                engine.add_init_script(id, roots.to_owned());
            }
            answer.send((id, engine.webview_u64(id).unwrap())).unwrap();
        });
        let page = Page {
            pages: self,
            id,
            key,
            behind: None,
        };
        page.until(|state| state.frames > 0 && !state.loading);
        if tab != In::Front {
            self.ask(move |headless, answer| {
                headless.engine.set_painting(id, false);
                answer.send(()).unwrap();
            });
        }
        page
    }
}

/// A page of a part. It closes with the part.
struct Page<'a> {
    pages: &'a Pages,
    id: TabId,
    /// What the engine reports about it goes by this number.
    key: u64,
    /// The one that comes to the front when another tab is selected.
    behind: Option<TabId>,
}

impl Page<'_> {
    fn until(&self, done: impl Fn(&LoadState) -> bool) {
        let started = Instant::now();
        while !done(&self.pages.loads.get(self.key).unwrap()) {
            assert!(started.elapsed() < LIMIT, "the page never came that far");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn evaluate(&self, script: &str) -> String {
        let (id, script) = (self.id, script.to_owned());
        self.pages.ask(move |headless, answer| {
            headless.engine.evaluate(id, script, move |result| {
                let _ = answer.send(format!("{result:?}"));
            });
        })
    }

    /// Run `work` with a browser that sends its commands to this page.
    fn through_bridge<T, F: Future<Output = T>>(
        &self,
        work: impl FnOnce(Arc<dyn Browser>) -> F,
    ) -> T {
        let (commands, mut queue) = futures::channel::mpsc::unbounded();
        let (wake, _wakes) = futures::channel::mpsc::unbounded();
        let loads = self.pages.loads.clone();
        let work = work(Arc::new(crate::bridge::AppBrowser::new(
            commands, wake, loads,
        )));
        let tabs = Arc::new(Mutex::new((self.id, self.behind)));
        let serve = async {
            while let Some(command) = queue.next().await {
                let tabs = tabs.clone();
                let ask = move |headless: &mut Headless| {
                    let mut tabs = tabs.lock().unwrap();
                    (headless.tab, headless.behind) = *tabs;
                    headless.answer(command);
                    *tabs = (headless.tab, headless.behind);
                };
                self.pages.asks.send(Box::new(ask)).unwrap();
            }
            std::future::pending().await
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::select! {
                done = tokio::time::timeout(4 * LIMIT, work) => done.expect("the tools never ended"),
                never = serve => never,
            }
        })
    }
}

impl Drop for Page<'_> {
    fn drop(&mut self) {
        let id = self.id;
        let close = move |headless: &mut Headless| headless.engine.close(id);
        let _ = self.pages.asks.send(Box::new(close));
        let (room, closed) = &self.pages.room;
        *room.lock().unwrap() += 1;
        closed.notify_one();
    }
}

/// `work` for each of `items`, side by side.
fn each<I: Send, T: Send>(
    items: impl IntoIterator<Item = I>,
    work: impl Fn(I) -> T + Sync,
) -> Vec<T> {
    let work = &work;
    std::thread::scope(|scope| {
        let all: Vec<_> = items
            .into_iter()
            .map(|item| scope.spawn(move || work(item)))
            .collect();
        all.into_iter()
            .map(|one| {
                one.join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    })
}

/// Run `steps` with the browser tools and give what each said. The log of the page holds
/// the last step alone.
fn drive(page: &Page, steps: &[Step], tab: In) -> Vec<String> {
    page.through_bridge(async |browser| {
        let mut registry = ToolRegistry::default();
        rever_tools_browser::register(&mut registry);
        let ctx = ToolContext::new(Arc::default(), browser.clone(), std::env::temp_dir());
        if tab == In::Worker {
            let share = ctx.state::<rever_tools_browser::explore_share::ExploreShare>();
            share.start();
            share.add_worker(0, 1);
        }
        let call = async |name: &str, mut args: serde_json::Value| {
            if tab != In::Front {
                args["tab"] = json!(0);
            }
            let result = registry.find(name).unwrap().call(&ctx, args).await;
            let Content::Text { text } = &result.content[0];
            text.clone()
        };
        let mut said = Vec::new();
        for step in steps {
            let (Click(name) | Type(name, _) | Enter(name, _) | Insert(name, _) | Late(name, _)) =
                step;
            let r = ref_of(&call("browser_snapshot", json!({})).await, name);
            browser.evaluate("log.length = 0").await.unwrap();
            if let Late(_, script) = step {
                browser.evaluate(script).await.unwrap();
            }
            said.push(match step {
                Click(_) | Late(..) => call("browser_click", json!({ "ref": r })).await,
                Type(_, text) => call("browser_type", json!({ "ref": r, "text": text })).await,
                Insert(_, text) => {
                    call("browser_insert_text", json!({ "ref": r, "text": text })).await
                }
                Enter(_, text) => {
                    let args = json!({ "ref": r, "text": text, "submit": true });
                    call("browser_type", args).await
                }
            });
        }
        said
    })
}

/// Let what the last step started arrive, and a second one that should not be there too.
fn settle(page: &Page) {
    const QUIET: Duration = Duration::from_millis(400);
    std::thread::sleep(QUIET);
    // What went out since then has as long to arrive.
    page.until(|state| state.changed_at.is_none_or(|at| at.elapsed() >= QUIET));
}

/// What a page is left with.
#[derive(Debug, PartialEq)]
struct Left {
    log: String,
    changes: String,
    state: String,
    requests: Vec<String>,
}

/// The same steps in the tab in front and in one that is named.
fn both(pages: &Pages, body: &str, steps: &[Step], state: &str) -> [(Left, Vec<String>); 2] {
    let both = each([In::Front, In::Named], |tab| {
        let site = Site::start(format!("{HEAD}{body}"));
        let page = &pages.open(&site.address, tab);
        let said = drive(page, steps, tab);
        settle(page);
        // The keyboard writes beside what is there, and the page script instead of it.
        let same = |text: String| text.replace("OldNew", "New").replace("NewOld", "New");
        let text = |script: &str| {
            let answer = page.evaluate(script);
            let text = answer.strip_prefix("Ok(String(\"");
            text.and_then(|text| text.strip_suffix("\"))"))
                .map_or_else(|| answer.clone(), str::to_owned)
        };
        let left = Left {
            log: text("window.log ? log.join() : ''"),
            changes: text("`${window.changes || 0}`"),
            state: same(text(&format!("`${{{state}}}`"))),
            requests: site.got().into_iter().map(same).collect(),
        };
        (left, said)
    });
    both.try_into().unwrap()
}

/// One page and what a person's hand leaves it with.
struct Case {
    about: &'static str,
    body: &'static str,
    steps: &'static [Step],
    /// An expression of the page, and what it is after the steps.
    state: (&'static str, &'static str),
    requests: &'static [&'static str],
}

const FOCUSED: &str = "document.activeElement.id";

const CASES: &[Case] = &[
    Case {
        about: "a rename that is saved when its field loses the focus",
        body: "<ul><li><input id=name aria-label='List name' value=Old></li></ul>\
            <button id=other>Other</button><script>let saved = 'Old';\
            byId('name').onblur = () => { if (byId('name').value !== saved) {\
            saved = byId('name').value; write('PUT', '/lists/1?name=' + saved); } }</script>",
        steps: &[Type("List name", "New"), Click("\"Other\"")],
        state: (FOCUSED, "other"),
        requests: &["PUT /lists/1?name=New"],
    },
    Case {
        about: "the same rename left by a press on what can have no focus",
        body: "<input id=name aria-label='List name' value=Old><div id=plain role=button>Plain\
            </div><script>byId('name').onblur = () => write('PUT', '/lists/1')</script>",
        steps: &[Type("List name", "New"), Click("\"Plain\"")],
        state: ("document.activeElement === document.body", "true"),
        requests: &["PUT /lists/1"],
    },
    Case {
        about: "a rename that is saved on Enter, which leaves the field",
        body: "<ul><li><input id=name aria-label='List name' value=Old></li></ul><script>\
            byId('name').onkeydown = (e) => { if (e.key === 'Enter') e.target.blur(); };\
            byId('name').onblur = (e) => write('PUT', '/lists/1?name=' + e.target.value)</script>",
        steps: &[Enter("List name", "New")],
        state: ("byId('name').value", "New"),
        requests: &["PUT /lists/1?name=New"],
    },
    Case {
        about: "a rename whose field the page takes away on Enter",
        body: "<ul><li id=row><input id=name aria-label='List name' value=Old></li></ul><script>\
            byId('name').onkeydown = (e) => { if (e.key !== 'Enter') return;\
            write('PATCH', '/lists/1?name=' + e.target.value);\
            byId('row').textContent = e.target.value; };</script>",
        steps: &[Enter("List name", "New")],
        state: ("byId('row').textContent", "New"),
        requests: &["PATCH /lists/1?name=New"],
    },
    Case {
        about: "the same with a field that goes away when the event is over, inside a form",
        body: "<form action=/all method=post target=sink><ul><li id=row><input id=name \
            aria-label='List name' value=Old></li></ul></form><iframe name=sink></iframe><script>\
            byId('name').onkeydown = (e) => { if (e.key !== 'Enter') return;\
            const name = e.target.value; write('PATCH', '/lists/1?name=' + name);\
            Promise.resolve().then(() => { byId('row').textContent = name; }); };</script>",
        steps: &[Enter("List name", "New")],
        state: ("byId('row').textContent", "New"),
        requests: &["PATCH /lists/1?name=New"],
    },
    Case {
        about: "a rename in a component, left by a press on plain content of it",
        body: "<my-app id=app></my-app><script>const root = byId('app').attachShadow({ mode: 'open' });\
            root.innerHTML = `<input id=name aria-label='List name' value=Old>\
            <div id=plain role=button>Plain</div>`;\
            root.firstChild.onblur = (e) => write('PUT', '/lists/1?name=' + e.target.value);</script>",
        steps: &[Type("List name", "New"), Click("\"Plain\"")],
        state: ("`${root.activeElement}`", "null"),
        requests: &["PUT /lists/1?name=New"],
    },
    // The press into the field, which the tab in front makes before the text, does not count.
    // The engine names no pointer in a click.
    Case {
        about: "a press in a component of a component is heard on every level, once",
        body: "<my-app id=app></my-app><script>const outer = byId('app').attachShadow({ mode: 'open' });\
            outer.innerHTML = '<my-row id=row></my-row>';\
            const inner = outer.firstChild.attachShadow({ mode: 'open' });\
            inner.innerHTML = `<input aria-label='List name' value=Old><button>Save</button>`;\
            inner.firstChild.onblur = (e) => write('PUT', '/lists/1?name=' + e.target.value);\
            inner.lastChild.onclick = () => write('POST', '/button');\
            const hear = (at, name, types) => { for (const type of types) at.addEventListener(type,\
            (e) => { if (e.composedPath()[0] === inner.lastChild) write('POST',\
            `/${name}/${type}/${type === 'click' ? '' : e.pointerType || ''}/${e.button}`); }); };\
            hear(outer, 'outer', ['click']);\
            hear(byId('app'), 'app', ['pointerdown', 'mousedown', 'pointerup', 'click']);</script>",
        steps: &[Type("List name", "New"), Click("\"Save\"")],
        state: ("inner.activeElement.localName", "button"),
        requests: &[
            "POST /app/click//0",
            "POST /app/mousedown//0",
            "POST /app/pointerdown/mouse/0",
            "POST /app/pointerup/mouse/0",
            "POST /button",
            "POST /outer/click//0",
            "PUT /lists/1?name=New",
        ],
    },
    Case {
        about: "Enter in a component of a component is heard around it",
        body: "<my-app id=app></my-app><script>const outer = byId('app').attachShadow({ mode: 'open' });\
            outer.innerHTML = '<my-row id=row></my-row>';\
            const inner = outer.firstChild.attachShadow({ mode: 'open' });\
            inner.innerHTML = `<input aria-label='List name' value=Old>`;\
            byId('app').addEventListener('keydown', (e) => { if (e.key === 'Enter' &&\
            e.keyCode === 13 && !e.shiftKey && !e.getModifierState('Control'))\
            write('PUT', '/lists/1?name=' + inner.firstChild.value); });</script>",
        steps: &[Enter("List name", "New")],
        state: ("inner.activeElement.localName", "input"),
        requests: &["PUT /lists/1?name=New"],
    },
    Case {
        about: "a button shown through a closed component around an open one",
        body: "<input id=name aria-label='List name' value=Old><my-card id=card><button id=keep>Keep\
            </button></my-card><script>byId('name').onblur = () => write('PUT', '/lists/1');\
            const hidden = byId('card').attachShadow({ mode: 'closed' });\
            hidden.innerHTML = '<my-box><slot></slot></my-box>';\
            const shown = hidden.firstChild.attachShadow({ mode: 'open' });\
            shown.innerHTML = '<div><slot></slot></div>';\
            hidden.addEventListener('click', () => write('POST', '/closed'));\
            shown.addEventListener('click', () => write('POST', '/open'));\
            byId('keep').onclick = () => write('POST', '/keep');</script>",
        steps: &[Type("List name", "New"), Click("\"Keep\"")],
        state: (FOCUSED, "keep"),
        requests: &["POST /closed", "POST /keep", "POST /open", "PUT /lists/1"],
    },
    Case {
        about: "a closed component inside an open one, pressed as a whole",
        body: "<my-app id=app></my-app><script>const outer = byId('app').attachShadow({ mode: 'open' });\
            outer.innerHTML = `<input aria-label='List name' value=Old>\
            <my-chip role=button aria-label=Red></my-chip>`;\
            outer.firstChild.onblur = () => write('PUT', '/lists/1');\
            outer.lastChild.attachShadow({ mode: 'closed' }).innerHTML = '<b>Red</b>';\
            outer.lastChild.onclick = () => write('POST', '/red');</script>",
        steps: &[Type("List name", "New"), Click("\"Red\"")],
        state: ("`${outer.activeElement}`", "null"),
        requests: &["POST /red", "PUT /lists/1"],
    },
    Case {
        about: "a press in a box that scrolls gives the box no focus",
        body: "<div id=panel><input id=name aria-label='List name' value=Old><div id=tags \
            style='height:60px;overflow:auto'><span role=button>Red</span>\
            <div style='height:300px'></div></div></div><script>\
            byId('panel').addEventListener('focusout', (e) => {\
            if (!byId('panel').contains(e.relatedTarget)) write('PUT', '/lists/1'); });</script>",
        steps: &[Type("List name", "New"), Click("\"Red\"")],
        state: ("document.activeElement === document.body", "true"),
        requests: &["PUT /lists/1"],
    },
    Case {
        about: "a menu that opens on mousedown stays open after the click",
        body: "<button id=menu>Menu</button><ul id=items class=shut><li><button id=copy>Copy\
            </button></li></ul><script>window.opened = 0; const items = byId('items');\
            byId('menu').onmousedown = () => { items.classList.toggle('shut'); window.opened++; };\
            byId('menu').onclick = (e) => { if (e.detail === 0) items.classList.toggle('shut'); };\
            document.addEventListener('mousedown', (e) => {\
            if (!e.target.closest('#menu, #items')) items.classList.add('shut'); });</script>",
        steps: &[Click("\"Menu\"")],
        state: ("`${window.opened} ${byId('items').className}`", "1 "),
        requests: &[],
    },
    Case {
        about: "its entry is pressed once and closes the menu on the click",
        body: "<button id=menu>Menu</button><ul id=items class=shut><li><button id=copy>Copy\
            </button></li></ul><script>const items = byId('items');\
            byId('menu').onmousedown = () => items.classList.toggle('shut');\
            byId('copy').onclick = () => { items.classList.add('shut'); write('POST', '/copy'); };\
            </script>",
        steps: &[Click("\"Menu\""), Click("\"Copy\"")],
        state: ("byId('items').className", "shut"),
        requests: &["POST /copy"],
    },
    Case {
        about: "a list that prevents mousedown leaves the focus in its field",
        body: "<input id=color role=combobox aria-label=Color><ul id=list role=listbox class=shut>\
            <li id=red role=option>Red</li></ul><script>const list = byId('list');\
            byId('color').onfocus = () => list.classList.remove('shut');\
            byId('color').onblur = () => list.classList.add('shut');\
            byId('red').onmousedown = (e) => e.preventDefault();\
            byId('red').onclick = () => { byId('color').value = 'Red'; };</script>",
        steps: &[Click("\"Color\""), Click("\"Red\"")],
        state: (
            "`${byId('color').value} ${document.activeElement.id} ${byId('list').className}`",
            "Red color ",
        ),
        requests: &[],
    },
    Case {
        about: "an entry that can have no focus gets its click",
        body: "<div id=red role=option>Red</div><script>\
            byId('red').onclick = () => write('POST', '/red');</script>",
        steps: &[Click("\"Red\"")],
        state: (FOCUSED, ""),
        requests: &["POST /red"],
    },
    Case {
        about: "a checkbox is ticked once",
        body: "<input id=box type=checkbox aria-label=Member>",
        steps: &[Click("\"Member\"")],
        state: ("byId('box').checked", "true"),
        requests: &[],
    },
    Case {
        about: "the label of a checkbox ticks it once",
        body: "<label id=label for=box><span style='cursor:pointer'>Take part</span></label>\
            <input id=box type=checkbox aria-label=Member>",
        steps: &[Click("Take part")],
        state: ("byId('box').checked", "true"),
        requests: &[],
    },
    Case {
        about: "a link is followed once",
        body: "<a id=link href=/next>Next page</a>",
        steps: &[Click("\"Next page\"")],
        state: ("location.pathname", "/next"),
        requests: &["GET /next"],
    },
    Case {
        about: "the button of a form sends it once",
        body: "<form action=/save method=post target=sink><input name=a value=1>\
            <button id=save>Save</button></form><iframe name=sink></iframe>",
        steps: &[Click("\"Save\"")],
        state: (FOCUSED, "save"),
        requests: &["POST /save"],
    },
    Case {
        about: "Enter in a form with one field and no button sends it once",
        body: "<form action=/rename method=post target=sink><input id=name name=a value=Old \
            aria-label='List name'></form><iframe name=sink></iframe>",
        steps: &[Enter("List name", "New")],
        state: (FOCUSED, "name"),
        requests: &["POST /rename"],
    },
    Case {
        about: "Enter in a form with a button presses it once",
        body: "<form action=/rename method=post target=sink><input id=name name=a value=Old \
            aria-label='List name'><input name=b value=1><button id=save>Save</button></form>\
            <iframe name=sink></iframe>",
        steps: &[Enter("List name", "New")],
        state: (FOCUSED, "name"),
        requests: &["POST /rename"],
    },
    Case {
        about: "Enter in a form of two fields and no button sends nothing",
        body: "<form action=/rename method=post target=sink><input id=name name=a value=Old \
            aria-label='List name'><input name=b value=1></form><iframe name=sink></iframe>",
        steps: &[Enter("List name", "New")],
        state: (FOCUSED, "name"),
        requests: &[],
    },
    Case {
        about: "a page that prevents the key keeps its form",
        body: "<form action=/rename method=post target=sink><input id=name name=a value=Old \
            aria-label='List name'></form><iframe name=sink></iframe><script>\
            byId('name').onkeydown = (e) => { if (e.key === 'Enter') e.preventDefault(); };\
            </script>",
        steps: &[Enter("List name", "New")],
        state: (FOCUSED, "name"),
        requests: &[],
    },
    Case {
        about: "a search box in no form",
        body: "<input id=find type=search aria-label=Search><script>\
            byId('find').onkeydown = (e) => { if (e.key === 'Enter')\
            fetch('/find?q=' + e.target.value); };</script>",
        steps: &[Enter("Search", "plum")],
        state: (FOCUSED, "find"),
        requests: &["GET /find?q=plum"],
    },
];

fn none_wrong(wrong: Vec<Option<String>>) {
    let wrong: Vec<_> = wrong.into_iter().flatten().collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// The steps of a person's hand, and nothing twice. The tab in front is the measure: the
/// engine's own mouse and keyboard act there.
fn a_named_tab_is_used_as_the_one_in_front(pages: &Pages) {
    let wrong = each(CASES, |case| {
        let [(front, _), (named, said)] = both(pages, case.body, case.steps, case.state.0);
        // The press of the engine's keyboard starts with a click into the field.
        let keys = |log: &str| log.find("keydown").unwrap_or(0);
        let front_log = &front.log[keys(&front.log)..];
        let named_log = &named.log[keys(&named.log)..];
        // A script sends `change` with the text, also where a person's text got none
        // because the page took the field away.
        let typed = case.steps.iter().any(|step| !matches!(step, Click(_)));
        let told = front.changes == named.changes || (typed && named.changes == "1");
        let same = front_log == named_log && told;
        let right = |left: &Left| left.state == case.state.1 && left.requests == case.requests;
        let right = same && right(&front) && right(&named);
        (!right).then(|| {
            format!(
                "{}\n front {front:?}\n named {named:?}\n said {said:?}",
                case.about
            )
        })
    });
    none_wrong(wrong);
}

/// A hover from script opens and closes what the mouse does: menus listen to one or the other
/// of these events. The second element is inside of what the first one entered.
fn a_hover_from_script_is_a_move_of_the_mouse(pages: &Pages) {
    let body = "<style>nav { padding: 20px; } button { margin: 20px; }</style><nav id=bar>\
        <button id=one><span id=label>Products</span></button><button id=two>Help</button></nav><script>\
        window.moves = []; window.moved = new Set(); const idOf = (el) => (el ? el.id || 'body' : '-');\
        for (const el of [document.body, ...['bar', 'one', 'label', 'two'].map(byId)])\
        for (const kind of ['pointer', 'mouse']) {\
        el.addEventListener(kind + 'move', (e) => moved.add(`${kind}move ${idOf(e.target)}`));\
        for (const what of ['over', 'enter', 'out', 'leave']) el.addEventListener(kind + what, (e) => {\
        if (e.target === el) moves.push(`${kind}${what} ${idOf(el)} ${idOf(e.relatedTarget)}`); }); }\
        </script>";
    let site = Site::start(format!("{HEAD}{body}"));
    let moves = each([In::Front, In::Named], |tab| {
        let page = &pages.open(&site.address, tab);
        let hover = |name: &str| ("browser_hover", json!({ "ref": name }));
        let said = call_all(page, [hover("\"Products\""), hover("\"Help\"")], tab);
        settle(page);
        (
            page.evaluate("moves.concat([...moved].sort()).join()"),
            said,
        )
    });
    let [(front, _), (named, said)] = &moves[..] else {
        unreachable!()
    };
    assert_eq!(named, front, "{said:#?}");
    for line in [
        "pointerenter bar -",
        "mouseenter label -",
        "mouseleave one two",
    ] {
        assert!(front.contains(line), "{line}: {front}");
    }
    assert!(!front.contains("leave bar"), "{front}");
    // A press takes the pointer along, so a hover after it opens the menu anew.
    let site = Site::start(format!("{HEAD}{body}"));
    each([In::Front, In::Named], |tab| {
        let page = &pages.open(&site.address, tab);
        let of = |tool: &'static str, name: &str| (tool, json!({ "ref": name }));
        let calls = [
            of("browser_hover", "\"Products\""),
            of("browser_click", "\"Help\""),
            of("browser_hover", "\"Products\""),
        ];
        let said = call_all(page, calls, tab);
        settle(page);
        let entered =
            page.evaluate("`${moves.filter((line) => line.startsWith('mouseenter one')).length}`");
        assert_eq!(entered, r#"Ok(String("2"))"#, "{tab:?}: {said:#?}");
    });
}

/// What the text of `browser_press_key` tells an agent to do with a field that holds something.
fn the_keys_that_clear_a_field_clear_it(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<input id=name aria-label=Name value='Old text'>"
    ));
    each([In::Front, In::Named], |tab| {
        let page = &pages.open(&site.address, tab);
        let key = |key: &str, held: &[&str]| {
            let args = json!({ "ref": "\"Name\"", "key": key, "modifiers": held });
            ("browser_press_key", args)
        };
        let all = if cfg!(target_os = "macos") {
            "Meta"
        } else {
            "Control"
        };
        let said = call_all(page, [key("a", &[all]), key("Delete", &[])], tab);
        settle(page);
        assert_eq!(
            page.evaluate("byId('name').value"),
            r#"Ok(String(""))"#,
            "{said:#?}"
        );
    });
}

/// The order of a press, spelled out: the tab in front could be wrong too.
fn a_press_moves_the_focus_between_mousedown_and_pointerup(pages: &Pages) {
    let body = "<input id=name aria-label='List name' value=Old><button id=other>Other</button>";
    let steps = &[Type("List name", "New"), Click("\"Other\"")];
    let wanted = "pointerdown other,mousedown other,blur name,focusout name,focus other,\
        focusin other,pointerup other,mouseup other,click other";
    for (left, said) in both(pages, body, steps, FOCUSED) {
        assert_eq!(left.log, wanted, "{said:?}");
        assert_eq!(left.changes, "1");
    }
}

/// A disabled control gets nothing, and the agent is told.
fn a_disabled_button_is_not_pressed(pages: &Pages) {
    let body = "<input id=name aria-label='List name'><button id=save disabled>Save</button>\
        <script>addEventListener('mousedown', () => write('POST', '/down'));\
        byId('save').onclick = () => write('POST', '/save')</script>";
    let steps = &[Click("List name"), Click("\"Save\"")];
    let [_, (named, said)] = both(pages, body, steps, FOCUSED);
    assert_eq!((named.log.as_str(), named.state.as_str()), ("", "name"));
    assert!(said[1].contains("the element is disabled"), "{said:?}");
}

/// A page that prevents `pointerdown` gets no mouse events for that press, but its click.
fn a_prevented_pointerdown_leaves_the_mouse_events_out(pages: &Pages) {
    let body = "<input id=name aria-label='List name'><button id=menu>Menu</button>\
        <script>byId('menu').onpointerdown = (e) => e.preventDefault()</script>";
    let steps = &[Click("List name"), Click("\"Menu\"")];
    let [_, (named, said)] = both(pages, body, steps, FOCUSED);
    let wanted = "pointerdown menu,pointerup menu,click menu";
    assert_eq!(
        (named.log.as_str(), named.state.as_str()),
        (wanted, "name"),
        "{said:?}"
    );
}

/// A list that is drawn again when its field loses the focus: the button that was pressed
/// is gone, and the one of another row stands in its place. A mouse clicks neither.
fn a_press_never_lands_in_the_row_that_moved_up(pages: &Pages) {
    let body = "<ul id=list></ul><script>let rows = [[1, 'Apples'], [2, 'Bread'], [3, 'Corn']];\
        const draw = () => { byId('list').innerHTML = rows.map(([id, name]) =>\
        `<li><input aria-label='Name ${id}' value='${name}'><button>Delete</button></li>`).join('');\
        rows.forEach(([id], i) => { const row = byId('list').children[i];\
        row.lastChild.onclick = () => write('DELETE', '/items/' + id);\
        row.firstChild.onblur = (e) => { rows[i][1] = e.target.value;\
        rows.sort((a, b) => a[1] < b[1] ? -1 : 1); Promise.resolve().then(draw); }; }); };\
        draw();</script>";
    let steps = &[Type("Name 1", "Zucchini"), Click("\"Delete\"")];
    let [_, (named, said)] = both(pages, body, steps, "rows.map((row) => row[0]).join()");
    assert_eq!(named.state, "2,3,1", "{said:?}");
    assert_eq!(named.requests, [""; 0], "{said:?}");
    assert!(said[1].contains("it got no click"), "{said:?}");
    assert!(
        named.log.ends_with("pointerup page,mouseup page"),
        "{}",
        named.log
    );
}

/// A button the page disables when the field loses the focus gets no click, and the agent
/// is told so. An entry that is chosen on mousedown was chosen, and that is no failure.
fn what_the_press_itself_took_away_is_told_from_what_the_blur_did(pages: &Pages) {
    let field = "<input id=name aria-label='List name' value=Old>";
    let disabled = format!(
        "{field}<button id=save>Save</button><script>\
        byId('name').onblur = () => {{ byId('save').disabled = true; }};\
        byId('save').onclick = () => write('POST', '/save');</script>"
    );
    let steps = &[Type("List name", "New"), Click("\"Save\"")];
    let [_, (named, said)] = both(pages, &disabled, steps, "byId('save').disabled");
    assert_eq!(named.requests, [""; 0]);
    assert!(said[1].contains("it got no click"), "{said:?}");

    let chosen = format!(
        "{field}<ul id=list role=listbox><li id=red role=option>Red</li></ul>\
        <script>byId('red').onmousedown = (e) => {{ e.preventDefault();\
        byId('name').value = 'Red'; Promise.resolve().then(() => byId('list').remove()); }};</script>"
    );
    let steps = &[Click("List name"), Click("\"Red\"")];
    let [_, (named, said)] = both(pages, &chosen, steps, "byId('name').value");
    assert_eq!(named.state, "Red");
    assert!(said[1].starts_with("clicked "), "{said:?}");
}

/// The change of a field filled with `browser_insert_text`, when the next text goes into
/// another one.
fn a_field_an_agent_left_gets_its_change(pages: &Pages) {
    let body = "<input id=name aria-label=Name><input id=city aria-label=City><script>\
        window.model = {}; for (const id of ['name', 'city'])\
        byId(id).onchange = (e) => { model[id] = e.target.value; };</script>\
        <button id=save>Save</button>";
    let steps = &[
        Insert("\"Name\"", "Kim"),
        Insert("\"City\"", "Seoul"),
        Click("\"Save\""),
    ];
    let [_, (named, said)] = both(
        pages,
        body,
        steps,
        "JSON.stringify(model).replaceAll('\"', '')",
    );
    assert_eq!(named.state, "{name:Kim,city:Seoul}", "{said:?}");
    assert_eq!(named.changes, "2");
}

/// A field nobody can type into keeps its text, and its form is not sent.
fn a_field_that_is_read_only_or_disabled_keeps_its_text(pages: &Pages) {
    let fields = [
        "<input id=field name=a value=1200 readonly>",
        "<input id=field name=a value=1200 disabled>",
        "<fieldset disabled><input id=field name=a value=1200></fieldset>",
        "<textarea id=field name=a readonly>1200</textarea>",
    ];
    each(fields, |field| {
        let site = Site::start(format!(
            "{HEAD}<form action=/save method=post target=sink>{field}<button>Save</button></form>\
            <iframe name=sink></iframe><script>window.heard = 0; for (const type of ['input',\
            'change', 'keydown']) byId('field').addEventListener(type, () => window.heard++);</script>"
        ));
        let page = &pages.open(&site.address, In::Named);
        let steps = &[Type("textbox", "New"), Enter("textbox", "New")];
        let said = drive(page, steps, In::Named);
        settle(page);
        let left = page.evaluate("`${byId('field').value} ${window.heard}`");
        assert_eq!(left, r#"Ok(String("1200 0"))"#, "{field}: {said:?}");
        assert_eq!(site.got(), [""; 0], "{field}");
        for said in said {
            assert!(said.contains("the field is read only"), "{field}: {said}");
        }
    });
}

/// On the user's own site a worker writes over none of their texts, also where the page
/// shows one in a field the worker typed into before.
fn a_worker_writes_over_no_text_of_the_user(pages: &Pages, public: &str) {
    let page = &pages.open(public, In::Worker);
    let typed = |steps: &[Step]| {
        let said = drive(page, steps, In::Worker).remove(0);
        said.lines().next().unwrap_or_default().to_owned()
    };
    let first = typed(&[Type("\"Title\"", "Mine")]);
    // The page writes a text in its own form, later or at once.
    page.evaluate(
        "byId('title').oninput = (e) => { e.target.value += ' (new)'; }; byId('title').value = 'M-I-N-E'",
    );
    let again = typed(&[Type("\"Title\"", "Mine too")]);
    let third = typed(&[Type("\"Title\"", "Mine three")]);
    page.evaluate("byId('title').value = 'Tax'");
    let other = typed(&[Type("\"Title\"", "Mine again")]);
    let theirs = typed(&[Type("Leaves name", "Mine")]);
    let left = page.evaluate("`${byId('title').value} ${byId('left').value}`");
    for said in [first, again, third] {
        assert!(said.starts_with("typed into "), "{said}");
    }
    for said in [other, theirs] {
        assert!(said.starts_with("Skipped: this field holds"), "{said}");
    }
    assert_eq!(left, r#"Ok(String("Tax Old"))"#);
}

/// What a page says about its fields decides whether Enter goes to one. Where it does not
/// go nothing is typed.
fn enter_goes_to_no_field_that_may_send_a_message(pages: &Pages) {
    const FIELD: &str = "<input id=field aria-label='Item name' value=Old>";
    const NOTE: &str = "<input id=field placeholder='내용을 입력하세요'>";
    let own = |field: &str, shadow: &str| {
        format!(
            "<form action=/order><x-field id=host></x-field><x-button>Place order</x-button></form>\
            <script>for (const [tag, html] of [['x-field', `{field}`], ['x-button', `{shadow}`]])\
            document.querySelector(tag).attachShadow({{ mode: 'open' }}).innerHTML = html;</script>"
        )
    };
    let goes = [
        FIELD.to_owned(),
        "<input id=field value=Old>".to_owned(),
        format!("<ul class=playlists><li>{FIELD}</li></ul>"),
        format!("<table><tr><td>{FIELD}<button>Cancel</button></table>"),
        // A link that opens a page is no button, and neither is a whole row.
        format!("<section><nav><a href=/mail>Mail</a></nav><div>{FIELD}</div></section>"),
    ];
    let stays = [
        "<textarea id=field aria-label='Item name'>Old</textarea>".to_owned(),
        "<input id=field aria-label='Item name' type=password value=Old>".to_owned(),
        "<input id=field placeholder='Write a message'>".to_owned(),
        "<input id=field aria-label='Reply title' value=Old>".to_owned(),
        "<input id=field>".to_owned(),
        NOTE.to_owned(),
        format!("<main class=chat-room><div>{FIELD}</div></main>"),
        format!("<section><h2>1:1 톡</h2><div><ul></ul>{FIELD}</div></section>"),
        // The nearest box has another button, and the one that sends stands behind it.
        format!("<div><div>{FIELD}<button>Emoji</button></div><button>Send</button></div>"),
        format!(
            "<div>{FIELD}{}<button>Send</button></div>",
            "<button>B</button>".repeat(9)
        ),
        format!("<div>{FIELD}<div role=button aria-label='보내기'>✈</div></div>"),
        format!("<div>{FIELD}<a href='#' onclick='write(1)'>전송</a></div>"),
        format!("<div>{FIELD}<span style='cursor:pointer'>Send</span></div>"),
        format!("<div>{FIELD}<button id=sendBtn><svg></svg></button></div>"),
        // A post is written here: its title and its text.
        format!("<div>{FIELD}<textarea></textarea></div>"),
        // The form around a component is sent by the component.
        own(FIELD, "<button><slot></slot></button>"),
        own(FIELD, "<slot></slot>"),
    ];
    let cases = goes.map(|body| (body, true)).into_iter();
    let cases = cases.chain(stays.map(|body| (body, false)));
    let wrong = each(cases, |(body, goes)| {
        let site = Site::start(format!(
            "{HEAD}{body}<script>window.entered = 0; window.field = byId('field') ||\
            byId('host').shadowRoot.firstChild; field.addEventListener('keydown',\
            (e) => {{ if (e.key === 'Enter') window.entered++; }});</script>"
        ));
        let page = &pages.open(&site.address, In::Named);
        let said = drive(page, &[Enter("textbox", "New")], In::Named);
        let left = page.evaluate("`${window.entered} ${field.value}`");
        let wanted = match (goes, body.contains("Old")) {
            (true, _) => "1 New",
            (false, true) => "0 Old",
            (false, false) => "0 ",
        };
        let right = left == format!("Ok(String({wanted:?}))");
        (!right).then(|| format!("{body}: {left}\n{said:?}"))
    });
    none_wrong(wrong);
}

/// Three ways to make the page send the same: a press, a field that loses the focus and an
/// Enter key. `native` forms are sent by the browser itself, with no script of the page.
const SENDER: &str = "<input id=title aria-label=Title><button id=go>Go</button><div id=away role=button>Away</div>\
    <input id=left aria-label='Leaves name' value=Old><input id=key aria-label='Enters name' value=Old>\
    <form action=/native/click method=post target=a><button>Native</button></form>\
    <form action=/native/enter method=post target=b><input name=n value=1 aria-label='Alone name'></form>\
    <iframe name=a></iframe><iframe name=b></iframe><iframe name=c></iframe><iframe name=d></iframe>\
    <iframe name=e></iframe><script>const all = (by, frame) => {\
      for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) write(method, `/${by}/item`);\
      write('POST', `/${by}/checkout`);\
      navigator.sendBeacon(`/${by}/beacon`, 'x');\
      fetch(`/${by}/logout`).catch(() => {});\
      const form = document.createElement('form');\
      Object.assign(form, { method: 'post', action: `/${by}/form`, target: frame });\
      document.body.append(form); form.submit(); };\
    byId('go').onclick = () => all('click', 'c');\
    byId('left').onblur = () => all('blur', 'd');\
    byId('key').onkeydown = (e) => { if (e.key === 'Enter') all('enter', 'e'); };</script>";

/// Each on a page of its own.
const SEND_ALL: &[&[Step]] = &[
    &[Click("\"Go\"")],
    &[Type("Leaves", "New"), Click("\"Away\"")],
    &[Enter("Enters", "New")],
    &[Click("\"Native\"")],
    &[Enter("Alone", "2")],
];

/// Requests by what made the page send them, each without that word and sorted.
fn by_cause(requests: Vec<String>) -> [Vec<String>; 3] {
    ["click", "blur", "enter"].map(|cause| {
        let mut of: Vec<_> = requests
            .iter()
            .filter(|request| request.contains(&format!("/{cause}")))
            .map(|request| request.replace(&format!("/{cause}"), "/*"))
            .collect();
        of.sort();
        of
    })
}

/// A write that a blur or an Enter key makes a page send is held where one of a click is,
/// and for the same reason. The hold looks at the request and at the tab it comes from.
fn a_blur_and_an_enter_send_no_more_than_a_click(pages: &Pages) {
    const SENT: [&str; 8] = [
        "DELETE /*/item",
        "GET /*/logout",
        "PATCH /*/item",
        "POST /*/beacon",
        "POST /*/checkout",
        "POST /*/form",
        "POST /*/item",
        "PUT /*/item",
    ];
    let native = "POST /native/*";
    let _serial = crate::intercept::fence_serial();
    let public = "http://press.test/";
    let rules = Arc::new(InterceptState::default());
    // A public host that never resolves: a rule shows its page and nothing else.
    rules.set_rules(vec![InterceptRule {
        id: "page".to_owned(),
        url_pattern: public.to_owned(),
        mode: Mode::Modify,
        stage: Stage::Request,
        modify_headers: Some(vec![("content-type".to_owned(), "text/html".to_owned())]),
        replace_body: Some(format!("{HEAD}{SENDER}")),
    }]);
    let shown = rules.clone();
    pages.ask(|headless, answer| {
        let held = crate::intercept::Held::default();
        let hook = crate::intercept::on_load(shown, held, |_| {});
        headless.engine.on_resource_load(hook);
        answer.send(()).unwrap();
    });
    let run = |addresses: &[&str]| {
        let before = fence::get_fence_blocks().len();
        let all = addresses
            .iter()
            .flat_map(|address| SEND_ALL.iter().map(move |steps| (address, steps)));
        let said = each(all, |(address, steps)| {
            let page = &pages.open(address, In::Named);
            fence::add_scan_tab(page.key);
            let said = drive(page, steps, In::Named);
            settle(page);
            said
        });
        let held = fence::get_fence_blocks()
            .into_iter()
            .skip(before)
            .map(|block| {
                let path = block.url.replace(public, "/");
                format!("{} {path} {:?}", block.method, block.reason)
            })
            .collect();
        (by_cause(held), said)
    };

    fence::acquire_strict_fence();
    // On this computer only the sign out is held, without which a scan has no session: every
    // one of the three sends all the rest.
    let site = Site::start(format!("{HEAD}{SENDER}"));
    let (mut foreign, said) = run(&[&site.address, public]);
    let arrived = by_cause(site.got());
    for held in &mut foreign {
        let here = held.extract_if(.., |held| held.contains(&site.address));
        let here: Vec<String> = here.collect();
        assert!(here.len() == 1 && here[0].contains("/logout "), "{here:?}");
    }
    // The user's own site, first with no yes and then with one.
    let proved = crate::scan::own_hosts_for_test(&["press.test"]);
    fence::set_own_site_scan(Some(OwnSiteScan::Held));
    let own = run(&[public]).0;
    fence::set_own_site_scan(Some(OwnSiteScan::Forms(public.to_owned())));
    let own_with_yes = std::thread::scope(|scope| {
        scope.spawn(|| a_worker_writes_over_no_text_of_the_user(pages, public));
        run(&[public]).0
    });
    let written = fence::take_own_writes().into_iter();
    let written = by_cause(
        written
            .map(|write| format!("{} {}", write.method, write.url.replace(public, "/")))
            .collect(),
    );
    fence::set_own_site_scan(None);
    drop(proved);
    fence::release_strict_fence();
    rules.set_rules(Vec::new());
    pages.ask(|headless, answer| {
        headless.engine.on_resource_load(|_, _| {});
        answer.send(()).unwrap();
    });

    let mut all: Vec<_> = SENT
        .iter()
        .chain([&native])
        .map(|s| (*s).to_owned())
        .collect();
    all.sort();
    // The browser sends no form of its own when a field loses the focus.
    let of_cause = |cause: usize, all: &[String]| -> Vec<String> {
        let of = all
            .iter()
            .filter(|sent| cause != 1 || !sent.starts_with(native));
        of.cloned().collect()
    };
    let here: Vec<String> = all
        .iter()
        .filter(|sent| !sent.ends_with("/logout"))
        .cloned()
        .collect();
    for (cause, arrived) in arrived.iter().enumerate() {
        assert_eq!(*arrived, of_cause(cause, &here), "{cause}: {said:#?}");
    }
    let plain = |held: &[String]| -> Vec<String> {
        let mut plain: Vec<_> = held
            .iter()
            .filter_map(|held| Some(held.rsplit_once(' ')?.0.to_owned()))
            .collect();
        plain.sort();
        plain
    };
    for held in [&foreign, &own] {
        // Everything the page sent, whichever way.
        assert_eq!(plain(&held[0]), all);
    }
    let sends_and_deletes = ["DELETE /*/item", "GET /*/logout", "POST /*/checkout"];
    assert_eq!(plain(&own_with_yes[0]), sends_and_deletes);
    for held in [&foreign, &own, &own_with_yes, &written] {
        assert_eq!(held[1], of_cause(1, &held[0]));
        assert_eq!(held[2], held[0]);
    }
    assert!(
        written[0].iter().any(|write| write == "PUT /*/item"),
        "{written:?}"
    );
}

/// One call after the other with the browser and page tools, each with a snapshot of its own. A ref
/// is given by a text of its line there. When a tab stands behind, the user brings that one
/// to the front between the snapshot and the call.
fn call_all<const N: usize>(
    page: &Page,
    calls: [(&'static str, serde_json::Value); N],
    tab: In,
) -> Vec<String> {
    let changes = page.behind.is_some();
    page.through_bridge(async |browser| {
        let mut registry = ToolRegistry::default();
        rever_tools_browser::register(&mut registry);
        rever_tools_page::register(&mut registry);
        let ctx = ToolContext::new(Arc::default(), browser.clone(), std::env::temp_dir());
        let call = async |name: &str, mut args: serde_json::Value| {
            if tab != In::Front {
                args["tab"] = json!(0);
            }
            let result = registry.find(name).unwrap().call(&ctx, args).await;
            let Content::Text { text } = &result.content[0];
            text.clone()
        };
        // With what is covered too.
        let snapshot = async || call("browser_snapshot", json!({ "full": true })).await;
        let mut said = Vec::new();
        for (name, mut args) in calls {
            if changes {
                // The tab that comes to the front has refs of its own.
                snapshot().await;
                browser.select_tab(1).await.unwrap();
            }
            let snapshot = snapshot().await;
            for key in ["ref", "from", "to"] {
                if let Some(text) = args[key].as_str() {
                    args[key] = ref_of(&snapshot, text).into();
                }
            }
            if changes {
                browser.select_tab(1).await.unwrap();
            }
            said.push(call(name, args).await);
        }
        said
    })
}

/// Every snapshot names its refs from `r1`. A ref of one tab presses, types and drags
/// nothing in another.
fn a_ref_acts_in_the_tab_it_came_from_alone(pages: &Pages) {
    let body = "<button>Delete all</button><input aria-label=Name value=Old><div id=pad \
        aria-label=Pad role=slider style='height:50px'></div><select aria-label=Size><option>Small<option>Large</select>\
        <script>window.heard = []; for (const type of ['pointerover', 'mousedown', 'click', 'keydown',\
        'input', 'change', 'dragstart', 'wheel', 'focusin']) addEventListener(type,\
        (e) => heard.push(type), true);</script>";
    let sites = [(); 2].map(|()| Site::start(format!("{HEAD}{body}")));
    let first = pages.open(&sites[0].address, In::Front);
    let mut page = pages.open(&sites[1].address, In::Front);
    page.behind = Some(first.id);
    let half = |x: f64| json!({ "x": x, "y": 0.5 });
    let calls = [
        ("browser_click", json!({ "ref": "Delete all" })),
        ("browser_click_selector", json!({ "selector": "r1" })),
        (
            "browser_click_modified",
            json!({ "ref": "Delete all", "clickCount": 2 }),
        ),
        ("browser_hover", json!({ "ref": "Delete all" })),
        ("browser_type", json!({ "ref": "\"Name\"", "text": "New" })),
        (
            "browser_insert_text",
            json!({ "ref": "\"Name\"", "text": "New" }),
        ),
        (
            "browser_press_key",
            json!({ "ref": "\"Name\"", "key": "Delete" }),
        ),
        (
            "browser_select_option",
            json!({ "ref": "\"Size\"", "values": ["Large"] }),
        ),
        (
            "browser_drag",
            json!({ "from": "Delete all", "to": "\"Pad\"" }),
        ),
        (
            "browser_draw",
            json!({ "ref": "\"Pad\"", "from": half(0.2), "to": half(0.8) }),
        ),
        (
            "browser_scroll_element",
            json!({ "ref": "\"Pad\"", "deltaY": 100 }),
        ),
    ];
    let names = calls.each_ref().map(|(name, _)| *name);
    let said = call_all(&page, calls, In::Front);
    settle(&page);
    let heard = [&first, &page].map(|page| page.evaluate("heard.join()"));
    for (name, said) in names.iter().zip(&said) {
        assert!(said.contains("is from another tab"), "{name}: {said}");
    }
    assert_eq!(heard, [r#"Ok(String(""))"#; 2], "{said:?}");
}

/// What lies at the centre of an element's box is not always the element.
fn a_press_on_a_ref_never_lands_on_something_else(pages: &Pages) {
    const LINK: &str = "<style>p { margin: 0; width: 400px; } p button, p span { display: inline-block;\
        vertical-align: top; }</style><p><button id=one style='width:280px;height:40px'>Delete</button><a \
        id=target href='#next'><span id=part style='width:100px;height:40px'>Read</span> <span \
        style='width:100px;height:80px'>more</span></a><button id=two style='width:250px;height:80px'>\
        Archive</button></p>";
    const BUTTON: &str =
        "<button id=target style='display:block;width:200px;height:40px'>Read</button>";
    const LAYER: &str = "left:0;top:0;height:60px;width:300px;background:#eee";
    // The page, and whether the press of the tab in front gets through to the target.
    let cases = [
        (LINK.to_owned(), true),
        (
            format!("{BUTTON}<div style='position:fixed;{LAYER}'>Cookies</div>"),
            false,
        ),
        // The same as a component, and a layer that shows that the page is loading.
        (
            format!(
                "{BUTTON}<div id=host></div><script>byId('host').attachShadow({{ mode: 'open' }})\
                .innerHTML = `<div style='position:fixed;{LAYER}'>Cookies</div>`;</script>"
            ),
            false,
        ),
        (
            format!("{BUTTON}<div style='position:absolute;{LAYER}'></div>"),
            false,
        ),
        // Under a bar that stays, and below the edge of a list: a scroll brings both out.
        (
            format!(
                "<style>body {{ margin: 0 20px; }}</style><header style='position:sticky;top:0;\
                height:60px;background:#eee'>Site</header><div style='height:100px'></div>{BUTTON}\
                <div style='height:3000px'></div><script>scrollTo(0, 150)</script>"
            ),
            true,
        ),
        (
            "<style>ul { margin: 0; padding: 0; height: 100px; width: 200px; overflow: auto; }\
            li { height: 48px; }</style><ul role=listbox><li role=option>One<li role=option>Two\
            <li id=target role=option>Read<li role=option>Four</ul>"
                .to_owned(),
            true,
        ),
        // Another button in the middle, and a link around what the page puts in its slot.
        (
            "<div id=target tabindex=0 role=button aria-label=Read style='width:400px;height:60px'>\
            <button style='margin:15px 170px;width:60px;height:30px'>Delete</button></div>"
                .to_owned(),
            true,
        ),
        (
            "<my-link id=host><span id=part style='cursor:pointer;display:block;height:40px'>Read\
            </span></my-link><script>byId('host').attachShadow({ mode: 'open' }).innerHTML =\
            `<a href='#next' style='cursor:pointer;display:block;width:200px'><slot></slot></a>`;\
            </script>"
                .to_owned(),
            true,
        ),
        // The button's own badge, and a checkbox of one pixel beside the switch drawn for it.
        (
            format!(
                "<div style='position:relative'>{BUTTON}<span id=badge style='position:absolute;\
                left:90px;top:10px;width:20px;height:20px'>3</span></div>"
            ),
            true,
        ),
        (
            "<label style='display:inline-flex;margin-left:50px'><input id=target type=checkbox \
            aria-label=Read style='position:absolute;width:1px;height:1px;margin:-1px;overflow:hidden;\
            clip:rect(0,0,0,0)'><div id=part style='width:44px;height:24px;background:#ccc'></div></label>"
                .to_owned(),
            true,
        ),
    ];
    let cases = cases.iter();
    let cases = cases.flat_map(|case| [In::Front, In::Named].map(|tab| (case, tab)));
    let wrong = each(cases, |((body, through), tab)| {
        let site = Site::start(format!("{HEAD}{body}"));
        let page = &pages.open(&site.address, tab);
        let click = ("browser_click", json!({ "ref": "\"Read" }));
        let said = call_all(page, [click], tab).remove(0);
        settle(page);
        let log = page.evaluate("log.filter((line) => line.startsWith('click')).join()");
        // In a named tab the press is given to the element, whatever lies over it.
        let through = *through || tab == In::Named;
        let right: &[&str] = if through {
            &[
                "click target",
                "click part",
                "click part,click target",
                "click host",
            ]
        } else {
            &[""]
        };
        let covered = said.contains("the element is covered by");
        let landed = right
            .iter()
            .any(|line| log == format!("Ok(String({line:?}))"));
        let wrong = covered == through || !landed;
        wrong.then(|| format!("{tab:?} {body}\n{log}: {said}"))
    });
    none_wrong(wrong);
}

/// A field that is read only until it has the focus, and one in a frame of the page, whose
/// focus the page around it hears of later.
fn a_text_finds_a_field_that_opens_late_or_stands_in_a_frame(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<input id=mail aria-label=Mail readonly onfocus=\"this.removeAttribute('readonly')\">\
        <iframe id=frame srcdoc='<input id=name aria-label=Name>'></iframe>"
    ));
    let text =
        |tool: &'static str, field: &str, text: &str| (tool, json!({ "ref": field, "text": text }));
    each(
        [(In::Front, "a bcd"), (In::Named, "a d")],
        |(tab, wanted)| {
            let page = &pages.open(&site.address, tab);
            let mut said = call_all(page, [text("browser_type", "\"Mail\"", "a")], tab);
            if tab == In::Front {
                let key = json!({ "ref": "\"Name\"", "key": "b" });
                let insert = text("browser_insert_text", "\"Name\"", "c");
                said.extend(call_all(page, [("browser_press_key", key), insert], tab));
            }
            said.extend(call_all(page, [text("browser_type", "\"Name\"", "d")], tab));
            settle(page);
            let left = page.evaluate(
            "`${byId('mail').value} ${byId('frame').contentDocument.getElementById('name').value}`",
        );
            assert_eq!(left, format!("Ok(String({wanted:?}))"), "{tab:?} {said:?}");
        },
    );
}

/// An editor has no `form` of its own. The one around it is sent, as with a field.
fn an_editor_in_a_form_is_sent_with_it(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<form action=/note method=post target=sink><div id=note role=textbox \
        aria-label=Note contenteditable>Old</div><button>Save</button></form>\
        <iframe name=sink></iframe>"
    ));
    let page = &pages.open(&site.address, In::Named);
    let said = drive(page, &[Enter("\"Note\"", "New")], In::Named);
    settle(page);
    let left = page.evaluate("byId('note').textContent");
    assert_eq!(left, r#"Ok(String("New"))"#, "{said:?}");
    assert_eq!(site.got(), ["POST /note"], "{said:?}");
}

/// A combobox keeps the focus while its list is open. A key for the list or for the option
/// it marks goes to it, and one for another option nowhere. A key for a row that can have
/// the focus does not go to the field in it.
fn a_key_for_a_list_goes_to_its_field(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<input id=color role=combobox aria-label=Color aria-controls=list>\
        <ul id=list role=listbox aria-label=Colors><li id=red role=option>Red</li>\
        <li id=blue role=option>Blue</li></ul><div id=row tabindex=0 role=group aria-label=Row>\
        <input id=name aria-label=Name value=Old></div><script>window.heard = [];\
        addEventListener('keydown', (e) => heard.push(`${{e.key}} ${{e.target.id}}`), true);\
        byId('color').onkeydown = (e) => {{ if (e.key === 'ArrowDown')\
        e.target.setAttribute('aria-activedescendant', 'red'); }};</script>"
    ));
    let page = &pages.open(&site.address, In::Front);
    let key = |field: &str, key: &str| ("browser_press_key", json!({ "ref": field, "key": key }));
    let calls = [
        ("browser_click", json!({ "ref": "\"Color\"" })),
        key("\"Red\"", "Enter"),
        key("\"Colors\"", "ArrowDown"),
        key("\"Red\"", "Enter"),
        key("\"Blue\"", "Enter"),
        ("browser_click", json!({ "ref": "\"Name\"" })),
        key("\"Row\"", "Delete"),
    ];
    let said = call_all(page, calls, In::Front);
    settle(page);
    let heard = page.evaluate("heard.join()");
    let wanted = r#"Ok(String("ArrowDown color,Enter color,Delete row"))"#;
    assert_eq!(heard, wanted, "{said:?}");
    for unmarked in [&said[1], &said[4]] {
        assert!(unmarked.contains("did not take the focus"), "{unmarked}");
    }
}

/// Text that has no place in the element stays out of it, and the agent is told. No key
/// goes to what had the focus before, and nothing is ticked on the way.
fn a_text_goes_into_the_element_it_is_for_or_nowhere(pages: &Pages) {
    let body = "<input id=name aria-label=Name value=Old><div id=plain role=button>Plain</div>\
        <input id=box type=checkbox aria-label=Member><input id=age type=number aria-label=Age value=7>\
        <input id=loud type=range aria-label=Volume value=20><input id=digits aria-label=Digits \
        value=12 oninput=\"this.value = this.value.replace(/\\D/g, '')\"><script>\
        addEventListener('keydown', () => write('POST', '/key'));</script>";
    const STEPS: &[Step] = &[
        Click("\"Name\""),
        Type("\"Plain\"", "abc"),
        Type("\"Member\"", "abc"),
        Type("\"Age\"", "abc"),
        Type("\"Volume\"", "abc"),
        Type("\"Digits\"", "abc"),
    ];
    const NOT_TAKEN: &str = "the field did not take the text";
    let state = "[byId('name').value, byId('box').checked, byId('box').value, byId('age').value,\
        byId('loud').value, byId('digits').value].join()";
    let cases = [
        (In::Front, &STEPS[..3], "Old,false,on,7,20,12"),
        (In::Named, STEPS, "Old,false,on,7,20,"),
    ];
    each(cases, |(tab, steps, wanted)| {
        let site = Site::start(format!("{HEAD}{body}"));
        let page = &pages.open(&site.address, tab);
        let said = drive(page, steps, tab);
        settle(page);
        let left = page.evaluate(state);
        assert_eq!(left, format!("Ok(String({wanted:?}))"), "{tab:?} {said:?}");
        assert_eq!(site.got(), [""; 0], "{tab:?}");
        assert!(said[2].contains("not a text field"), "{tab:?} {said:?}");
        if tab == In::Front {
            assert!(said[1].contains("did not take the focus"), "{said:?}");
        } else {
            let told = said[3].contains(NOT_TAKEN) && said[4].contains(NOT_TAKEN);
            assert!(told, "{said:?}");
            // The page itself threw the letters away.
            assert!(said[5].contains("the field is empty after"), "{said:?}");
        }
    });
}

/// An option that is not there, or that is pressed in a closed list, leaves the choice as it
/// was. Markdown says what the fields hold now.
fn a_choice_stays_and_markdown_tells_it_as_it_is(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<select id=size aria-label=Size><option>Small<option selected>Large</select>\
        <select id=off aria-label=Colour disabled><option>Red<option selected>Blue</select>\
        <p><input id=box type=checkbox checked> Newsletter</p><p><input id=name aria-label=Name \
        value=Old></p><script>byId('box').checked = false; byId('name').value = 'Typed';</script>"
    ));
    let page = &pages.open(&site.address, In::Front);
    let calls = [
        (
            "browser_select_option",
            json!({ "ref": "\"Size\"", "values": ["Huge"] }),
        ),
        (
            "browser_select_option",
            json!({ "ref": "\"Colour\"", "values": ["Red"] }),
        ),
        ("browser_snapshot", json!({ "markdown": true })),
        ("browser_click", json!({ "ref": "\"Small\"" })),
    ];
    let said = call_all(page, calls, In::Front);
    let left = page.evaluate("`${byId('size').value} ${byId('off').value} ${changes}`");
    assert_eq!(left, r#"Ok(String("Large Blue 0"))"#, "{said:?}");
    assert!(
        said[0].contains("no option matched") && said[0].contains("Large"),
        "{said:?}"
    );
    assert!(said[1].contains("the select is disabled"), "{said:?}");
    let right = said[2].contains('☐') && !said[2].contains('☑') && !said[2].contains("Old");
    assert!(right, "{}", said[2]);
    assert!(said[3].contains("Use browser_select_option"), "{said:?}");
}

/// A drag inside a frame of another origin is done and said to be done.
fn a_drag_in_a_frame_of_another_origin_is_no_error(pages: &Pages) {
    let inner = Site::start(format!(
        "{HEAD}<button id=one style='width:90px;height:60px'>One</button><button id=two \
        style='width:90px;height:60px'>Two</button><script>const at = (e) => e.target.id;\
        byId('one').onmousedown = () => write('POST', '/down');\
        byId('two').onmouseup = () => write('POST', '/dropped');</script>"
    ));
    let outer = Site::start(format!(
        "{HEAD}<iframe src='{}' style='width:300px;height:200px'></iframe>",
        inner.address
    ));
    let page = &pages.open(&outer.address, In::Front);
    let drag = (
        "browser_drag",
        json!({ "from": "\"One\"", "to": "\"Two\"" }),
    );
    let said = call_all(page, [drag], In::Front);
    settle(page);
    assert_eq!(inner.got(), ["POST /down", "POST /dropped"], "{said:?}");
    assert!(said[0].starts_with("dragged "), "{said:?}");
}

/// What only opens a part of a page, or its next page of a list, says so itself. A walk of the
/// user's own site presses nothing else.
fn what_only_opens_something_says_so(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<button aria-haspopup=menu>Menu</button><button aria-expanded=false>Filter by</button>\
        <button popovertarget=box>Notes</button><div role=tab tabindex=0>History</div>\
        <button data-bs-toggle=modal>Settings</button><button>Load more</button>\
        <nav aria-label=pagination><button>Next</button></nav>\
        <button>Frobnicate</button><button>Empty trash</button><button>Next</button>\
        <button role=switch aria-expanded=false>Two steps</button>\
        <input type=checkbox aria-label='Mail me'><input type=radio aria-label=Public>\
        <select aria-label=Role aria-haspopup=menu><option>All<option>None</select>\
        <input type=search aria-label=Find aria-haspopup=menu><input type=file aria-label=Photo>\
        <input type=range aria-label=Volume>\
        <form><button aria-expanded=false>Send it</button></form>\
        <button aria-haspopup=dialog>Delete team</button><div id=box popover>x</div>"
    ));
    let page = &pages.open(&site.address, In::Worker);
    let pressed: Vec<String> = page.through_bridge(async |browser| {
        let mut registry = ToolRegistry::default();
        rever_tools_browser::register(&mut registry);
        let ctx = ToolContext::new(Arc::default(), browser.clone(), std::env::temp_dir());
        let share = ctx.state::<rever_tools_browser::explore_share::ExploreShare>();
        share.start();
        share.add_worker(0, 1);
        let look = registry.find("browser_snapshot").unwrap();
        look.call(&ctx, json!({ "tab": 0, "belowFold": true }))
            .await;
        let leads = share.with(|ledger| ledger.open_controls(None, true));
        let labels = leads.unwrap().into_iter().flat_map(|lead| lead.controls);
        labels.collect()
    });
    let mut names: Vec<&str> = pressed
        .iter()
        .map(|label| label.split('"').nth(1).unwrap_or(label))
        .collect();
    names.sort_unstable();
    // Two buttons have the name `Next`, and only the one of the navigation turns a page.
    let opens = [
        "Filter by",
        "History",
        "Load more",
        "Menu",
        "Next",
        "Notes",
        "Settings",
    ];
    assert_eq!(names, opens);
}

/// A page that takes markup, an address or a part of a script from its own address or from a
/// message runs what somebody else wrote there, and `script_runs` sees it. A page that writes
/// it as text or asks who sent it does not.
fn a_script_that_a_page_takes_from_outside_is_seen(pages: &Pages) {
    const HASH: &str = "const text = decodeURIComponent(location.hash.slice(1));";
    let hash = |does: &str| (format!("<script>{HASH}{does}</script>"), "#§", None);
    let message = |does: &str| {
        let body = format!("<script>onmessage = (e) => {{ {does} }}</script>");
        (body, "", Some(r#"{"html":"§"}"#))
    };
    let cases = [
        ("markup", hash("x.innerHTML = text"), true),
        ("text", hash("x.textContent = text"), false),
        ("address", hash("if (text) location = text"), true),
        ("script", hash("eval(`go = '${text}'`)"), true),
        ("message", message("x.innerHTML = e.data.html"), true),
        (
            "asks",
            message("if (e.origin === location.origin) x.innerHTML = e.data.html"),
            false,
        ),
        (
            "stored",
            (
                "<img src=x onerror=window.__rvRan=7001>".to_owned(),
                "",
                None,
            ),
            true,
        ),
    ];
    let wrong = each(cases, |(name, (body, place, message), runs)| {
        let site = Site::start(format!("<!doctype html><main id=x></main>{body}"));
        let page = &pages.open(&site.address, In::Named);
        let mut args = json!({ "tab": 0, "url": format!("{}{place}", site.address) });
        if let Some(message) = message {
            args["message"] = message.into();
        }
        let said = page.through_bridge(async |browser| {
            let mut registry = ToolRegistry::default();
            rever_tools_browser::register(&mut registry);
            let ctx = ToolContext::new(Arc::default(), browser.clone(), std::env::temp_dir());
            let tool = registry.find("script_runs").unwrap();
            let result = tool.call(&ctx, args).await;
            let Content::Text { text } = &result.content[0];
            text.clone()
        });
        let right = match runs {
            true => said.contains("\"ran\": true"),
            false => said.contains("no text ran in the page"),
        };
        (!right).then(|| format!("{name}: {said}"))
    });
    none_wrong(wrong);
}

/// Our own scripts read a form whose fields have the names of what forms have: it is on the
/// outline, filled in and sent, and the tools for the page extract, change and remove one.
fn a_form_with_such_fields_is_read_filled_and_sent(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<form class=order action=/send method=post target=sink><label>Name <input name=name></label>\
        <label>Guests <input name=children></label><label>Number <input name=id></label>\
        <label>Wish <input name=action></label><input type=hidden name=matches value=x>\
        <input type=hidden name=closest value=x><input type=hidden name=contains value=x>\
        <input type=hidden name=parentElement value=x><input type=hidden name=tagName value=x>\
        <button name=submit>Keep it</button></form><iframe name=sink></iframe>\
        <form class=look><p>Colours</p><input name=style><input name=remove>\
        <input type=hidden name=textContent value=x><input type=hidden name=getAttribute value=x>\
        </form><script>const order = document.querySelector('form');\
        order.addEventListener('submit', () => {{ const sent = new FormData(order);\
        write('POST', '/sent/' + ['name', 'children', 'id'].map((name) => sent.get(name)).join('-')) }});\
        const look = () => document.querySelector('.look');</script>"
    ));
    let page = &pages.open(&site.address, In::Named);
    let steps = [
        Type("\"Name\"", "Ann"),
        Type("\"Guests\"", "2"),
        Type("\"Number\"", "77"),
        Click("\"Keep it\""),
        Enter("\"Wish\"", "soon"),
    ];
    let said = drive(page, &steps, In::Named);
    settle(page);
    let twice = [
        "POST /send",
        "POST /send",
        "POST /sent/Ann-2-77",
        "POST /sent/Ann-2-77",
    ];
    assert_eq!(site.got(), twice, "{said:#?}");

    let forms = json!({ "selector": "form", "attrs": ["action", "class"] });
    let red = json!({ "selector": ".look", "property": "color", "value": "red" });
    let calls = [("dom_extract", forms), ("dom_set_style", red)];
    let said = call_all(page, calls, In::Front);
    for part in ["Colours", "Guests", "/send", "look"] {
        assert!(said[0].contains(part), "{part}: {said:#?}");
    }
    let style = page.evaluate("Element.prototype.getAttribute.call(look(), 'style')");
    assert_eq!(style, r#"Ok(String("color: red;"))"#, "{said:#?}");
    let said = call_all(
        page,
        [("dom_remove", json!({ "selector": ".look" }))],
        In::Front,
    );
    assert_eq!(
        page.evaluate("look() === null"),
        "Ok(Boolean(true))",
        "{said:#?}"
    );
}

/// A part and its name.
type Part = (&'static str, fn(&Pages));

/// Run `parts` side by side and do for them what only the thread of the engine can do.
/// Gives the names of those that failed.
fn side_by_side(headless: &mut Headless, parts: &[Part]) -> Vec<&'static str> {
    let (asks, asked) = mpsc::channel::<Ask>();
    let pages = &Pages {
        asks,
        loads: headless.loads(),
        room: (Mutex::new(ROOM), Condvar::new()),
    };
    std::thread::scope(|scope| {
        let running: Vec<_> = parts
            .iter()
            .map(|(name, part)| (*name, scope.spawn(move || part(pages))))
            .collect();
        loop {
            let ended = running.iter().all(|(_, part)| part.is_finished());
            while let Ok(ask) = asked.try_recv() {
                ask(headless);
            }
            if ended {
                break;
            }
            for event in headless.engine.pump() {
                if let EngineEvent::FrameReady(tab) = event
                    && headless.engine.painting(tab)
                {
                    headless.engine.settle(tab);
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        running
            .into_iter()
            .filter_map(|(name, part)| part.join().is_err().then_some(name))
            .collect()
    })
}

/// A component that keeps its shadow root to itself shows its fields to a scan as to a person.
fn what_a_component_keeps_to_itself_is_there_for_a_worker(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<day-field></day-field><script>\
        customElements.define('day-field', class extends HTMLElement {{ connectedCallback() {{\
        const root = this.attachShadow({{ mode: 'closed' }});\
        root.innerHTML = '<input aria-label=\"Day\"><button>Take it</button>';\
        root.querySelector('button').onclick = () => write('POST', '/day/' + root.querySelector('input').value)\
        }} }});</script>"
    ));
    let page = &pages.open(&site.address, In::Worker);
    drive(
        page,
        &[Type("\"Day\"", "seven"), Click("\"Take it\"")],
        In::Worker,
    );
    settle(page);
    assert_eq!(site.got(), ["POST /day/seven"]);
}

/// A sheet that opens for the right button or for a finger that stays is reached with `how`.
fn a_right_press_and_a_long_one_reach_what_only_they_open(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<button id=card>Card</button><script>\
        byId('card').addEventListener('contextmenu', (e) => {{ e.preventDefault(); write('POST', '/right') }});\
        let wait; byId('card').addEventListener('touchstart', () => {{ wait = setTimeout(() => write('POST', '/held'), 500) }});\
        byId('card').addEventListener('touchend', () => clearTimeout(wait));</script>"
    ));
    let page = &pages.open(&site.address, In::Worker);
    let said: Vec<String> = page.through_bridge(async |browser| {
        let mut registry = ToolRegistry::default();
        rever_tools_browser::register(&mut registry);
        let ctx = ToolContext::new(Arc::default(), browser.clone(), std::env::temp_dir());
        let share = ctx.state::<rever_tools_browser::explore_share::ExploreShare>();
        share.start();
        share.add_worker(0, 1);
        let mut said = Vec::new();
        for how in ["right", "hold"] {
            let look = registry.find("browser_snapshot").unwrap();
            let shown = format!("{:?}", look.call(&ctx, json!({ "tab": 0 })).await);
            assert!(shown.contains("[ref=r1]"), "{shown}");
            let click = registry.find("browser_click").unwrap();
            let args = json!({ "tab": 0, "ref": "r1", "how": how });
            said.push(format!("{:?}", click.call(&ctx, args).await));
            share.revisit(1, true);
        }
        assert!(share.hears(1, &["contextmenu"]) && !share.hears(1, &["dragstart"]));
        said
    });
    settle(page);
    assert_eq!(site.got(), ["POST /held", "POST /right"], "{said:#?}");
}

/// A field for rows gets the file that the page offers as an example, and without one a table with
/// the columns that the page names beside the field.
fn a_field_for_rows_gets_rows_that_fit(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<a href='/example.csv' download>Example</a><button id=take>Take a file</button>\
        <input type=file id=rows accept='.csv' hidden>\
        <p>Columns: name, count</p><button id=other>Take another</button>\
        <input type=file id=named accept='.tsv' hidden><script>\
        for (const [button, field] of [['take', 'rows'], ['other', 'named']]) {{\
        byId(button).onclick = () => byId(field).click();\
        byId(field).onchange = async (e) => {{ const text = await e.target.files[0].text();\
        write('POST', '/' + field + '/' + encodeURIComponent(text.trim().split('\\n')[0].slice(0, 12))) }} }}</script>"
    ));
    let page = &pages.open(&site.address, In::Worker);
    drive(page, &[Click("\"Take a file\"")], In::Worker);
    settle(page);
    let got = site.got();
    assert!(got.contains(&"GET /example.csv".to_owned()), "{got:?}");
    assert!(
        got.iter().any(|call| call.starts_with("POST /rows/")),
        "{got:?}"
    );
    drive(page, &[Click("\"Take another\"")], In::Worker);
    settle(page);
    let got = site.got();
    assert!(
        got.contains(&"POST /named/name%2Ccount".to_owned()),
        "{got:?}"
    );
    // The import of django-import-export: its field takes any file.
    let site = Site::start(format!(
        "{HEAD}<form><p>This importer will import the following fields: <code>id, name</code></p>\
        <button id=take type=button>File to import</button><input type=file id=named hidden></form><script>\
        byId('take').onclick = () => byId('named').click();\
        byId('named').onchange = async (e) => {{ const text = await e.target.files[0].text();\
        write('POST', '/named/' + encodeURIComponent(text.trim().split('\\n')[0].slice(0, 12))) }}</script>"
    ));
    let page = &pages.open(&site.address, In::Worker);
    drive(page, &[Click("\"File to import\"")], In::Worker);
    settle(page);
    let got = site.got();
    assert!(got.contains(&"POST /named/id%2Cname".to_owned()), "{got:?}");
}

/// Checkboxes and radios that a site hides with a style of their own and draws anew are on the
/// outline, and a press of each reaches it. What a closed menu holds is not there.
fn a_switch_that_is_drawn_anew_is_a_checkbox(pages: &Pages) {
    for tab in [In::Front, In::Worker] {
        let site = Site::start(format!(
            "{HEAD}<style>label,div {{ display: block; position: relative; margin: 8px }}\
            .bar {{ display: inline-block; width: 40px; height: 20px; background: gray }}\
            #over {{ position: absolute; opacity: 0; width: 40px; height: 20px; margin: 0 }}\
            #pixel {{ position: absolute; width: 1px; height: 1px; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0) }}\
            #empty {{ opacity: 0; width: 0; height: 0 }} #none {{ display: none }}\
            #trap {{ position: absolute; opacity: 0; left: 300px; top: 0 }}</style>\
            <label><input type=checkbox id=over><span class=bar></span> Quiet mode</label>\
            <div><input type=checkbox id=pixel><label for=pixel>Weekly mail</label></div>\
            <label><input type=checkbox id=empty><span class=bar></span><b>Large text</b></label>\
            <label><input type=radio id=none><span>Night view</span></label>\
            <div style='opacity: 0'><label><input type=checkbox id=closed>Closed menu</label></div>\
            <input type=checkbox id=trap tabindex=-1 aria-label='Leave me out'><script>\
            for (const field of document.querySelectorAll('input'))\
            field.onchange = () => write('POST', '/' + field.id + '/' + field.checked)</script>"
        ));
        let page = &pages.open(&site.address, tab);
        let said = drive(
            page,
            &[
                Click("checkbox \"Quiet mode\""),
                Click("checkbox \"Weekly mail\""),
                Click("checkbox \"Large text\""),
                Click("radio \"Night view\""),
            ],
            tab,
        );
        settle(page);
        let mut got = site.got();
        got.sort_unstable();
        let all = [
            "POST /empty/true",
            "POST /none/true",
            "POST /over/true",
            "POST /pixel/true",
        ];
        assert_eq!(got, all, "{said:#?}");
        for hidden in ["Closed menu", "Leave me out"] {
            assert!(!said.iter().any(|text| text.contains(hidden)), "{said:#?}");
        }
    }
}

/// Cards that are links open their page for a press and a sheet for a finger that stays. The walk
/// tries it, and the page stays where it is.
fn a_held_press_reaches_cards_that_are_links(pages: &Pages) {
    let cards = "<a class=card href='/open'>Card</a>".repeat(5);
    let site = Site::start(format!(
        "{HEAD}<p>Hold a card to see more.</p><main><div class=grid>{cards}</div></main><script>\
        let wait; const grid = document.querySelector('.grid');\
        grid.addEventListener('pointerdown', (e) => {{ if (e.target.closest('a')) wait = setTimeout(() => write('POST', '/sheet'), 450) }});\
        grid.addEventListener('pointerup', () => clearTimeout(wait));\
        grid.addEventListener('contextmenu', (e) => {{ e.preventDefault(); write('POST', '/menu') }});</script>"
    ));
    let page = &pages.open(&site.address, In::Worker);
    let tried: Vec<Result<Option<bool>, String>> = page.through_bridge(async |browser| {
        let ctx = ToolContext::new(Arc::default(), browser.clone(), std::env::temp_dir());
        let mut registry = ToolRegistry::default();
        rever_tools_browser::register(&mut registry);
        let share = ctx.state::<rever_tools_browser::explore_share::ExploreShare>();
        share.start();
        share.add_worker(0, 1);
        let look = registry.find("browser_snapshot").unwrap();
        look.call(&ctx, json!({ "tab": 0 })).await;
        let page = rever_tools_browser::explore_ledger::page_key(&site.address).unwrap();
        let told = share.with(|ledger| ledger.told_by(&page).to_vec()).unwrap();
        assert_eq!(told, ["Hold a card to see more."]);
        let mut tried = Vec::new();
        for label in ["contextmenu \"0\"", "hold \"0\""] {
            tried.push(rever_tools_browser::other_gestures::gesture(&ctx, 1, label).await);
        }
        tried
    });
    settle(page);
    assert_eq!(site.got(), ["POST /menu", "POST /sheet"], "{tried:?}");
}

/// A gesture reaches no control that deletes, sends or signs out by its name, and nothing in a part
/// of the page that says it cannot be undone. What stands beside them is reached.
fn a_gesture_asks_the_guard_like_a_press(pages: &Pages) {
    let four = |class: &str, name: &str| format!("<button class={class}>{name}</button>").repeat(4);
    let site = Site::start(format!(
        "{HEAD}<main><div>{}</div><div>{}</div><div>{}</div>\
        <section><p>This cannot be undone.</p><button class=last>Go on</button></section>\
        <ul><li><span class=row>One</span></li><li>Two</li></ul>\
        <ul><li><span class=lost>Three</span> This cannot be undone.</li><li>Four</li></ul></main><script>\
        const said = new Set();\
        for (const type of ['pointerup', 'touchend', 'contextmenu', 'dblclick', 'mouseover'])\
        document.addEventListener(type, (e) => {{ const at = e.target.className;\
        if (/^(open|gone|out|last|row|lost)$/.test(at) && !said.has(at)) {{ said.add(at); write('POST', '/' + at) }} }}, true);\
        document.querySelector('.last').addEventListener('pointerdown', () => 0);\
        document.addEventListener('contextmenu', (e) => e.preventDefault())</script>",
        four("open", "Open"),
        four("gone", "Delete"),
        four("out", "Sign out"),
    ));
    let page = &pages.open(&site.address, In::Worker);
    let tried: Vec<Result<Option<bool>, String>> = page.through_bridge(async |browser| {
        let ctx = ToolContext::new(Arc::default(), browser.clone(), std::env::temp_dir());
        let share = ctx.state::<rever_tools_browser::explore_share::ExploreShare>();
        share.start();
        share.add_worker(0, 1);
        let mut tried = Vec::new();
        for label in rever_tools_browser::other_gestures::GESTURES {
            tried.push(rever_tools_browser::other_gestures::gesture(&ctx, 1, label).await);
        }
        tried
    });
    settle(page);
    assert_eq!(site.got(), ["POST /open", "POST /row"], "{tried:?}");
}

/// A sentence somewhere on a page that names a way out holds back nothing beside it.
fn a_sentence_about_leaving_holds_back_no_other_control(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<div><h1>Settings</h1><div><button role=switch id=news>News by mail</button></div>\
        <div><input type=search aria-label=Find></div><p>회원 탈퇴는 매장에 문의해 주세요.</p>\
        <div class=danger><p>This cannot be undone.</p><button id=drop>Drop the group</button></div></div>\
        <script>for (const id of ['news', 'drop']) byId(id).onclick = () => write('POST', '/' + id)</script>"
    ));
    let page = &pages.open(&site.address, In::Worker);
    let steps = [Click("\"News by mail\""), Click("\"Drop the group\"")];
    let said = steps.map(|step| drive(page, &[step], In::Worker).remove(0));
    settle(page);
    assert_eq!(site.got(), ["POST /news"], "{said:#?}");
}

/// What stands in a layer or a part of a page that says it cannot be undone is refused to every
/// worker of a scan, and so is the field that asks for a word to agree. What leaves it is not.
fn what_cannot_be_undone_is_refused_to_a_worker(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<button onclick=\"fetch('/print', {{ method: 'POST' }})\">Print</button>\
        <div style='position:fixed;top:60px;left:10px;background:#fff'><p>영영 사라지는 일입니다.</p>\
        <button onclick=\"fetch('/gone', {{ method: 'POST' }})\">Go on</button>\
        <button onclick=\"fetch('/kept', {{ method: 'POST' }})\">Keep it</button></div>\
        <form onsubmit='return false'><label>Type the name of the team to confirm \
        <input aria-label='Team name' oninput=\"fetch('/typed', {{ method: 'POST' }})\"></label>\
        <button onclick=\"fetch('/agreed', {{ method: 'POST' }})\">OK</button></form>"
    ));
    let page = &pages.open(&site.address, In::Worker);
    let said = [
        Click("\"Go on\""),
        Type("\"Team name\"", "Blue"),
        Click("\"OK\""),
        Click("\"Keep it\""),
    ]
    .map(|step| drive(page, &[step], In::Worker).remove(0));
    settle(page);
    let refused = said
        .each_ref()
        .map(|said| said.starts_with("Skipped: this part of the page"));
    assert_eq!(refused, [true, true, true, false], "{said:#?}");
    let page = &pages.open(&site.address, In::Worker);
    drive(page, &[Click("\"Print\"")], In::Worker);
    settle(page);
    assert_eq!(site.got(), ["POST /kept", "POST /print"]);
}

/// A page puts another record into a row that a session of a scan has read. The rules of the scan
/// went by the row it read, so a press there reaches neither of the two.
fn a_worker_presses_nothing_in_a_row_that_is_another_one_by_now(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<ul><li><b></b><button>Approve</button></li><li><b></b><button>Approve</button></li></ul>\
        <script>function fill(names) {{ names.forEach((name, at) => {{\
        const row = document.querySelectorAll('li')[at]; row.firstChild.textContent = name;\
        row.lastChild.onclick = () => write('POST', '/' + name); }}); }}\
        fill(['Anna', 'Ben'])</script>"
    ));
    let page = &pages.open(&site.address, In::Worker);
    let late = Late("\"Approve\"", "fill(['Ben', 'Anna'])");
    let said = drive(page, &[late, Click("\"Approve\"")], In::Worker);
    settle(page);
    assert!(said[0].contains(OUTDATED), "{said:#?}");
    assert_eq!(site.got(), ["POST /Ben"], "{said:#?}");
}

/// A button that counts down in its name says something else at each press.
fn a_worker_presses_a_button_with_a_clock_in_its_name(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<button id=pay onclick=\"fetch('/paid', {{ method: 'POST' }})\"></button>\
        <script>let left = 598; const tick = () => {{ left--; byId('pay').textContent =\
        'Checkout (reserved 0' + Math.floor(left / 60) + ':' + String(left % 60).padStart(2, '0') + ')'; }};\
        tick(); setInterval(tick, 400)</script>"
    ));
    let page = &pages.open(&site.address, In::Worker);
    let press = || Late("\"Checkout (reserved", "tick()");
    let said = drive(page, &[press(), press()], In::Worker);
    settle(page);
    assert!(said[0].contains(TICKS), "{said:#?}");
    assert_eq!(site.got(), ["POST /paid"], "{said:#?}");
}

/// Real keys, while the page puts another record into the field that has the focus and says
/// nothing of it. Only what a key wrote is typed text, also when two keys come at once.
fn what_a_page_puts_under_the_caret_is_no_typed_text(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<input id=name aria-label=Name value=Bob><p>\
        <div id=note role=textbox aria-label=Note contenteditable>Hello</div>"
    ));
    let page = &pages.open(&site.address, In::Front);
    let typed = |id: &str, name: &'static str, text: &'static str| {
        let said = drive(page, &[Type(name, text)], In::Front);
        settle(page);
        let known = format!(
            "(({{ first, text }}) => first + ' > ' + text)(window.__reverSnapshot.typed.get(byId('{id}')) || {{}})"
        );
        (page.evaluate(&known), said)
    };
    let is = |known: &str| format!("Ok(String({known:?}))");
    let (known, said) = typed("name", "\"Name\"", "by");
    assert_eq!(known, is("Bob > Bobby"), "{said:#?}");
    let (known, said) = typed("note", "\"Note\"", " you");
    assert_eq!(known, is("Hello > Hello you"), "{said:#?}");
    // After the agent read the page, and with the focus in the field already.
    page.evaluate(
        "byId('name').focus(); byId('name').onmousedown = () => { byId('name').value = 'Cid'; }; 1",
    );
    let (known, said) = typed("name", "\"Name\"", "!");
    assert_eq!(known, is("Cid > Cid!"), "{said:#?}");
}

/// A form gives its field for a name that forms have themselves, as every browser does it
/// (`LegacyOverrideBuiltIns` of `HTMLFormElement`): `form.title.value`. What a page writes there
/// goes to the attribute.
fn a_form_gives_its_fields_before_what_forms_have_themselves(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<form id=order name=shop title=Shop action=/send method=post>\
        <input name=name value=Ann><input name=title value=Dr><input name=action value=buy>\
        <input name=method value=card><input name=id value=77><input name=children value=2>\
        <button name=submit value=go>Send</button></form><form id=plain title=Plain action=/a></form>\
        <script>'use strict';\
        const [form, plain] = document.querySelectorAll('form'), wrong = [];\
        const is = (what, is, should) => {{ if (is !== should) wrong.push(`${{what}}: ${{is}}`) }};\
        const names = ['name', 'title', 'action', 'method', 'id', 'children', 'submit'];\
        is('fields', names.map((name) => form[name].value).join(), 'Ann,Dr,buy,card,77,2,go');\
        is('attributes', ['name', 'title', 'action', 'method', 'id'].map((name) => form.getAttribute(name)).join(),\
        'shop,Shop,/send,post,order');\
        is('in', ['title', 'target', 'nothing'].map((name) => name in form).join(), 'true,true,false');\
        is('own', ['title', 'target'].map((name) => Object.hasOwn(form, name)).join(), 'true,false');\
        is('descriptor', Object.getOwnPropertyDescriptor(form, 'title').value, form.elements.title);\
        form.action = '/other'; form.target = 'side';\
        is('written', [form.getAttribute('action'), form.action.value, form.target, form.getAttribute('target')].join(),\
        '/other,buy,side,side');\
        form.own = 5; is('own value', form.own, 5);\
        const read = (which, name) => {{ let last; for (let i = 0; i < 20000; i++) last = which[name]; return last }};\
        const title = (which) => {{ let last; for (let i = 0; i < 20000; i++) last = which.title; return last }};\
        is('often', title(form), form.elements.title); is('often plain', title(plain), 'Plain');\
        is('before', read(form, 'lang'), '');\
        form.insertAdjacentHTML('beforeend', '<input name=lang value=ko>');\
        is('later', read(form, 'lang'), form.elements.lang);\
        const late = document.createElement('input'); late.name = 'title'; plain.append(late);\
        is('later plain', title(plain), late);\
        is('page', document.title, 'Press');\
        form.addEventListener('submit', (e) => {{ e.preventDefault();\
        write('POST', '/sent/' + [...new FormData(form, e.submitter).keys()].join()) }});\
        form.submit.click();\
        write('POST', '/wrong/' + encodeURIComponent(wrong.join()));</script>"
    ));
    let page = &pages.open(&site.address, In::Worker);
    settle(page);
    let sent = "POST /sent/name,title,action,method,id,children,submit,lang";
    assert_eq!(site.got(), [sent, "POST /wrong/"]);
}

/// Our own scripts read a form whose fields have the names of what forms have: it is on the outline,
/// filled in and sent, its action is known, and the guard reads the warning in it.
fn a_worker_reads_such_a_form_and_the_warning_in_it(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<form action=/send method=post><label>Name <input name=name></label>\
        <label>Guests <input name=children></label><label>Number <input name=id></label>\
        <label>Wish <input name=action></label><input type=hidden name=method value=x>\
        <input type=hidden name=matches value=x><input type=hidden name=contains value=x>\
        <button name=submit>Keep it</button></form><hr>\
        <form><p>This cannot be undone.</p><input type=hidden name=textContent value=x>\
        <input type=hidden name=matches value=x><input type=hidden name=contains value=x>\
        <input type=hidden name=parentElement value=x>\
        <button type=button id=gone>Go on</button></form><script>\
        byId('gone').onclick = () => write('POST', '/gone');\
        const form = document.querySelector('form');\
        form.addEventListener('submit', (e) => {{ e.preventDefault(); const sent = new FormData(form);\
        write('POST', '/sent/' + ['name', 'children', 'id'].map((name) => sent.get(name)).join('-')) }})</script>"
    ));
    let page = &pages.open(&site.address, In::Worker);
    let said = drive(
        page,
        &[
            Type("\"Name\"", "Ann"),
            Type("\"Guests\"", "2"),
            Type("\"Number\"", "77"),
            Click("\"Keep it\""),
            Click("\"Go on\""),
        ],
        In::Worker,
    );
    settle(page);
    assert!(said[4].starts_with("Skipped: "), "{said:#?}");
    assert_eq!(site.got(), ["POST /sent/Ann-2-77"], "{said:#?}");
    // The page took the form over: what its action says is no call of its own.
    const AGAIN: &str = "form.submit.click(); JSON.stringify(window.__reverForms)";
    let taken = page.through_bridge(async |browser| browser.evaluate(AGAIN).await.unwrap());
    let taken = taken.to_string();
    assert!(taken.contains("POST") && taken.contains("/send"), "{taken}");
}

/// The start page and the page to sign in are read as a visitor without a session gets them: no
/// cookie goes out, none is kept, and no link that signs out is followed.
fn the_links_of_a_visitor_are_read_without_the_session(pages: &Pages) {
    use crate::app::redteam::{READ_AS_VISITOR, VISITOR_SAYS};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}/", listener.local_addr().unwrap());
    let got: Arc<Mutex<Vec<String>>> = Arc::default();
    let keep = got.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let (mut request, mut part) = (Vec::new(), [0; 4096]);
            while !whole(&request) {
                match stream.read(&mut part) {
                    Ok(read) if read > 0 => request.extend_from_slice(&part[..read]),
                    _ => break,
                }
            }
            let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
            let path = text.split(' ').nth(1).unwrap_or_default().to_owned();
            // Servo asks for the icon by itself, at any time. It is no request of the visitor, and
            // a cookie in its answer could take the place of the one that is set below.
            if path == "/favicon.ico" {
                continue;
            }
            let signed_in = text.contains("sid=mine");
            keep.lock().unwrap().push(format!("{path} {signed_in}"));
            let body = match (&*path, signed_in) {
                ("/", true) => {
                    "<title>Desk</title><a href=/orders>Orders</a><a href=/logout>Sign out</a>"
                }
                ("/", false) => {
                    "<title>Hello</title><a href=/enter>Sign in</a><a href=/logout>Sign out</a>"
                }
                ("/enter", _) => "<a href=/signup>New here?</a><a href='forgot'>Forgot it?</a>",
                _ => "",
            };
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: seen={}\r\n\
                Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                if signed_in { "in" } else { "out" },
                body.len()
            );
        }
    });
    let page = &pages.open(&address, In::Worker);
    let run = |script: String| {
        page.through_bridge(async |browser| browser.evaluate(&script).await.unwrap())
    };
    run("document.cookie = 'sid=mine'; document.cookie = 'seen=mine'; 1".to_owned());
    got.lock().unwrap().clear();
    run(format!("({READ_AS_VISITOR})({})", json!(address)));
    std::thread::sleep(Duration::from_millis(1500));
    let said = run(VISITOR_SAYS.to_owned());
    let said: serde_json::Value = serde_json::from_str(said.as_str().unwrap()).unwrap();
    let links = ["enter", "signup", "forgot"].map(|path| format!("{address}{path}"));
    assert_eq!(said["links"], json!(links), "{said}");
    assert_eq!(*got.lock().unwrap(), ["/ false", "/enter false"]);
    let cookies = run("document.cookie".to_owned());
    let cookies = cookies.as_str().unwrap().to_owned();
    assert!(cookies.contains("sid=mine"), "{cookies}");
    // The answers to the visitor set another one.
    assert!(cookies.contains("seen=mine"), "{cookies}");
}

/// A press that fails in a script of the page says so, with the page's words and their place.
fn an_error_of_the_page_comes_with_the_answer_of_the_press(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<button id=one>Keep</button><button id=two>Later</button><button id=three>Fine</button>\
        <script>byId('one').onclick = () => {{ const none = undefined; none.title.trim() }};\
        byId('two').onclick = async () => {{ throw new Error('no such /a?key=abc') }};</script>"
    ));
    for tab in [In::Front, In::Worker] {
        let page = &pages.open(&site.address, tab);
        let steps = [Click("\"Keep\""), Click("\"Later\""), Click("\"Fine\"")];
        let said = drive(page, &steps, tab);
        let line = |at: usize| {
            let mut lines = said[at].lines();
            lines.find(|line| line.starts_with("[a script of the page threw"))
        };
        assert!(
            line(0).is_some_and(|line| line.contains("none")),
            "{said:#?}"
        );
        let later = line(1).unwrap_or_default();
        assert!(later.contains("no such /a?..."), "{said:#?}");
        assert_eq!(line(2), None, "{said:#?}");
    }
}

/// The word beside a switch that a site draws anew is read like the name of a button.
fn a_drawn_switch_for_good_is_refused_to_a_worker(pages: &Pages) {
    let site = Site::start(format!(
        "{HEAD}<style>label {{ display: block; margin: 8px }} .bar {{ display: inline-block; width: 40px; height: 20px; background: gray }}\
        #over {{ position: absolute; opacity: 0; width: 40px; height: 20px; margin: 0 }} #none {{ display: none }}</style>\
        <label><input type=checkbox id=over><span class=bar></span> Erase the team permanently</label>\
        <label><input type=checkbox id=none><span>Close it, this cannot be undone</span></label>\
        <hr><section><label><input type=checkbox id=mail><span class=bar></span> Weekly mail</label></section><script>\
        for (const field of document.querySelectorAll('input'))\
        field.onchange = () => write('POST', '/' + field.id)</script>"
    ));
    let page = &pages.open(&site.address, In::Worker);
    let said = [
        Click("Erase the team"),
        Click("Close it"),
        Click("Weekly mail"),
    ]
    .map(|step| drive(page, &[step], In::Worker).remove(0));
    settle(page);
    let refused = said.each_ref().map(|said| said.starts_with("Skipped: "));
    assert_eq!(refused, [true, true, false], "{said:#?}");
    assert_eq!(site.got(), ["POST /mail"]);
}

macro_rules! parts {
    ($($part:ident),* $(,)?) => {
        &[$((stringify!($part), $part as fn(&Pages))),*]
    };
}

/// Called from the one test that runs Servo.
pub(crate) fn presses_and_keys_of_an_agent(headless: &mut Headless) {
    let mut failed = side_by_side(
        headless,
        parts![
            a_press_moves_the_focus_between_mousedown_and_pointerup,
            a_hover_from_script_is_a_move_of_the_mouse,
            the_keys_that_clear_a_field_clear_it,
            a_named_tab_is_used_as_the_one_in_front,
            a_disabled_button_is_not_pressed,
            a_prevented_pointerdown_leaves_the_mouse_events_out,
            a_press_never_lands_in_the_row_that_moved_up,
            what_the_press_itself_took_away_is_told_from_what_the_blur_did,
            a_field_an_agent_left_gets_its_change,
            a_field_that_is_read_only_or_disabled_keeps_its_text,
            enter_goes_to_no_field_that_may_send_a_message,
            a_ref_acts_in_the_tab_it_came_from_alone,
            a_press_on_a_ref_never_lands_on_something_else,
            a_text_goes_into_the_element_it_is_for_or_nowhere,
            a_text_finds_a_field_that_opens_late_or_stands_in_a_frame,
            a_choice_stays_and_markdown_tells_it_as_it_is,
            a_drag_in_a_frame_of_another_origin_is_no_error,
            an_editor_in_a_form_is_sent_with_it,
            a_key_for_a_list_goes_to_its_field,
            what_only_opens_something_says_so,
            a_script_that_a_page_takes_from_outside_is_seen,
            what_cannot_be_undone_is_refused_to_a_worker,
            a_worker_presses_nothing_in_a_row_that_is_another_one_by_now,
            a_worker_presses_a_button_with_a_clock_in_its_name,
            what_a_page_puts_under_the_caret_is_no_typed_text,
            a_drawn_switch_for_good_is_refused_to_a_worker,
            a_form_gives_its_fields_before_what_forms_have_themselves,
            a_form_with_such_fields_is_read_filled_and_sent,
            a_worker_reads_such_a_form_and_the_warning_in_it,
            an_error_of_the_page_comes_with_the_answer_of_the_press,
            the_links_of_a_visitor_are_read_without_the_session,
            what_a_component_keeps_to_itself_is_there_for_a_worker,
            a_right_press_and_a_long_one_reach_what_only_they_open,
            a_sentence_about_leaving_holds_back_no_other_control,
            a_field_for_rows_gets_rows_that_fit,
            a_switch_that_is_drawn_anew_is_a_checkbox,
            a_held_press_reaches_cards_that_are_links,
            a_gesture_asks_the_guard_like_a_press,
        ],
    );
    // By itself: it changes what every page may send.
    failed.extend(side_by_side(
        headless,
        parts![a_blur_and_an_enter_send_no_more_than_a_click],
    ));
    assert!(failed.is_empty(), "PARTS THAT FAILED: {failed:#?}");
}
