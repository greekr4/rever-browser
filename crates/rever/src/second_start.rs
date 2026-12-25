//! The app started once more on a data folder that has its window already. That window comes
//! to the front and opens the address: this process asks for it over the control socket.

use std::fs::File;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rever_control::client::ControlClient;
use rever_control::socket::BAD_TOKEN;
use serde_json::{Value, json};
use url::Url;

use crate::app::Launch;
use crate::app::tab_control::outside_url_refusal;
use crate::bridge::WINDOW_CLOSED;
use crate::lock_data_dir;
use crate::profile_windows::is_anothers;

/// How this process ends when the window that is open did not take over.
pub(crate) const NOT_SHOWN: i32 = 3;

/// The other process may be starting, with no socket yet, or ending, with the lock soon free
/// ([`Refusal::NotYet`]).
pub(crate) const PATIENCE: Duration = Duration::from_secs(10);

/// Whose the data folder is.
pub(crate) enum Turn {
    /// This process's. Without a lock when the folder takes none.
    Mine(Option<File>),
    /// Another one's, and its window took over.
    Shown,
    /// Another one's, and its window did not take over.
    NotShown(String),
}

/// Why the window did not take over.
enum Refusal {
    /// The other process may be starting or ending: no window answers.
    NotYet(String),
    /// Its window answers, and this stays its answer.
    Stays(String),
}

pub(crate) fn take(data_dir: &Path, launch: &Launch, patience: Duration) -> Turn {
    let until = Instant::now() + patience;
    loop {
        match lock_data_dir(data_dir) {
            // The window that had it may be starting again with another proxy.
            Ok(Some(lock)) if !is_anothers(data_dir) => return Turn::Mine(Some(lock)),
            Ok(_) => {}
            Err(error) => {
                eprintln!("[rever] cannot lock {}: {error}", data_dir.display());
                return Turn::Mine(None);
            }
        }
        match show(data_dir, launch, until) {
            Ok(()) => return Turn::Shown,
            Err(Refusal::Stays(why)) => return Turn::NotShown(why),
            Err(Refusal::NotYet(why)) if Instant::now() >= until => return Turn::NotShown(why),
            Err(Refusal::NotYet(_)) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// Ask the process that has the data folder to show its window with the address of `launch`.
fn show(data_dir: &Path, launch: &Launch, until: Instant) -> Result<(), Refusal> {
    let file = std::fs::read(data_dir.join("control-endpoint.json"));
    let endpoint: Value = file
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| Refusal::NotYet("it has no control socket".to_owned()))?;
    let text = |key: &str| endpoint[key].as_str().unwrap_or_default();
    let mut client =
        ControlClient::connect(text("socket"), text("token")).map_err(Refusal::NotYet)?;
    let stays = |why: &str| Err(Refusal::Stays(why.to_owned()));
    let Launch {
        url,
        open_panel: None,
        self_check: None,
        say: None,
        ui_shot: None,
    } = launch
    else {
        return stays("it takes an address and no options");
    };
    // The window has no way to tell this process from an agent's.
    if url
        .as_ref()
        .is_some_and(|url| outside_url_refusal(url, true).is_err())
    {
        return stays("it takes http and https addresses only");
    }
    let args = json!({ "url": url.as_ref().map(Url::as_str) });
    let (answer, answered) = mpsc::channel();
    // On a thread of its own: a window that hangs would keep this process for minutes.
    std::thread::spawn(move || answer.send(client.request("__show", args)));
    answered
        .recv_timeout(until.saturating_duration_since(Instant::now()))
        .map_err(|_| Refusal::NotYet("its window does not answer".to_owned()))?
        .map(drop)
        .map_err(|why| {
            // The file of the run before, a window that closes, and a socket that ends with it.
            let passing = [BAD_TOKEN, WINDOW_CLOSED, "control socket"];
            if passing.iter().any(|passing| why.contains(passing)) {
                Refusal::NotYet(why)
            } else {
                Refusal::Stays(why)
            }
        })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rever_control_server::{ServerOptions, ToolServer, start_with};
    use rever_tools_api::tool::{BoxFuture, Browser, ToolContext, ToolRegistry};

    use super::*;
    use crate::scan::Scratch;

    /// The window of the first start: it notes the addresses.
    #[derive(Default)]
    struct Window(Mutex<Vec<Option<String>>>);

    impl Browser for Window {
        fn show_window<'a>(&'a self, url: Option<&'a str>) -> BoxFuture<'a, Result<(), String>> {
            self.0.lock().unwrap().push(url.map(str::to_owned));
            Box::pin(async { Ok(()) })
        }
    }

    fn serve(folder: &Path, window: Arc<Window>) -> ToolServer {
        let context = ToolContext::new(Arc::default(), window, folder.to_owned());
        // A second start is no process of the first one.
        let options = ServerOptions {
            trusted_root: None,
            ..ServerOptions::default()
        };
        start_with(
            Arc::new(ToolRegistry::default()),
            Arc::new(context),
            options,
        )
        .unwrap()
    }

    fn asks(url: Option<&str>) -> Launch {
        Launch {
            url: url.map(|url| Url::parse(url).unwrap()),
            ..Launch::default()
        }
    }

    const SHORT: Duration = Duration::from_millis(300);

    #[test]
    fn the_window_that_is_open_gets_the_address_also_when_it_is_only_starting() {
        let folder = Scratch::new("second");
        let _first = lock_data_dir(folder.path()).unwrap().unwrap();
        // Left by a run that crashed.
        let left = json!({ "socket": folder.path().join("control.sock"), "token": "old" });
        let file = folder.path().join("control-endpoint.json");
        std::fs::write(file, left.to_string()).unwrap();
        let window = Arc::new(Window::default());
        std::thread::scope(|scope| {
            let second =
                scope.spawn(|| take(folder.path(), &asks(Some("https://a.test/?q=1")), PATIENCE));
            std::thread::sleep(SHORT);
            let _server = serve(folder.path(), window.clone());
            assert!(matches!(second.join().unwrap(), Turn::Shown));
            assert!(matches!(
                take(folder.path(), &asks(None), PATIENCE),
                Turn::Shown
            ));
        });
        let shown = window.0.lock().unwrap();
        assert_eq!(*shown, [Some("https://a.test/?q=1".to_owned()), None]);
    }

    #[test]
    fn a_start_that_nobody_takes_over_says_so() {
        let folder = Scratch::new("nobody");
        let _first = lock_data_dir(folder.path()).unwrap().unwrap();
        let turn = take(folder.path(), &asks(None), SHORT);
        assert!(matches!(turn, Turn::NotShown(why) if why == "it has no control socket"));

        let window = Arc::new(Window::default());
        let _server = serve(folder.path(), window.clone());
        let options = Launch {
            open_panel: Some("console"),
            ..asks(Some("https://a.test/"))
        };
        // It waited ten seconds for a window that never takes these.
        let started = Instant::now();
        let turn = take(folder.path(), &options, PATIENCE);
        assert!(matches!(turn, Turn::NotShown(why) if why.contains("no options")));
        let turn = take(folder.path(), &asks(Some("file:///etc/hosts")), PATIENCE);
        assert!(matches!(turn, Turn::NotShown(why) if why.contains("https")));
        assert!(started.elapsed() < PATIENCE / 2);
        assert!(window.0.lock().unwrap().is_empty());
    }

    #[test]
    fn only_an_answer_that_may_change_is_asked_for_again() {
        use rever_control::socket::{Access, Call, Client, Reply, serve};
        // What the window says first, and the start ends with: `None` when it asks again.
        for (first, ends) in [
            ("unknown tool: __show", Some("unknown tool")),
            ("the page engine opened no tab", Some("opened no tab")),
            (BAD_TOKEN, None),
            (WINDOW_CLOSED, None),
        ] {
            let folder = Scratch::new("answers");
            let _first = lock_data_dir(folder.path()).unwrap().unwrap();
            let asked = Mutex::new(0);
            let handler = move |_: Call, _: Access, _: &Client| {
                let mut asked = asked.lock().unwrap();
                *asked += 1;
                if *asked == 1 {
                    Reply::error(first)
                } else {
                    Reply::result(json!(true))
                }
            };
            let socket = folder.path().join("control.sock");
            let server = serve(&socket, "t", None, Arc::new(handler)).unwrap();
            let endpoint = json!({ "socket": server.path(), "token": "t" }).to_string();
            std::fs::write(folder.path().join("control-endpoint.json"), endpoint).unwrap();
            let started = Instant::now();
            let turn = take(folder.path(), &asks(None), PATIENCE);
            assert!(started.elapsed() < PATIENCE / 2, "{first}");
            match ends {
                Some(ends) => {
                    assert!(
                        matches!(turn, Turn::NotShown(why) if why.contains(ends)),
                        "{first}"
                    );
                }
                None => assert!(matches!(turn, Turn::Shown), "{first}"),
            }
        }
    }

    // Quit, and started again at once.
    #[test]
    fn a_folder_that_comes_free_is_taken() {
        let folder = Scratch::new("free");
        let first = lock_data_dir(folder.path()).unwrap().unwrap();
        std::thread::scope(|scope| {
            let second = scope.spawn(|| take(folder.path(), &asks(None), PATIENCE));
            std::thread::sleep(SHORT);
            first.unlock().unwrap();
            assert!(matches!(second.join().unwrap(), Turn::Mine(Some(_))));
        });
    }

    // Its launcher starts the window again, or deletes the folder.
    #[test]
    fn a_folder_whose_launcher_waits_is_left_to_it() {
        let folder = Scratch::new("launcher");
        crate::profile_windows::mark_open(folder.path());
        let turn = take(folder.path(), &asks(None), SHORT);
        assert!(matches!(turn, Turn::NotShown(_)));
        assert!(lock_data_dir(folder.path()).unwrap().is_some());
    }
}
