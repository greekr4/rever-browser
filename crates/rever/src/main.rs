//! rever: a GPUI interface around Servo page views.
//!
//! Usage: rever [--panel=NAME] [--say=TEXT] [--self-check=DIR] [--ui-shot=DIR] [URL]
//!        rever api list <api.json> | rever api call <api.json> <command> [--flag value ...]
//!   --panel=NAME      start with a bottom panel open (traffic, console, ...).
//!   --say=TEXT        put TEXT in the chat composer 2 seconds after start; the user
//!                     sends it. A debug build sends it itself (port harness).
//!   --self-check=DIR  after 8 seconds write DIR/frame.png (the page as handed to the
//!                     interface) and DIR/state.json, then quit. Used by the port harness.
//!   --ui-shot=DIR     offscreen, write preview PNGs of the chip bar, command palette
//!                     and decoder in light and dark themes to DIR, then quit.
//!   api list, api call, api export
//!                     run an API bundle and exit before any window opens.
//!
//! `app` holds the window's state, `panels` the panel crates' views and what they need
//! from the app, `shell` draws the window.

mod agent;
mod agent_acp;
mod agent_api;
mod api_keys;
mod app;
mod bridge;
mod chat_agents;
mod cookie_import_tool;
mod debug;
mod engine;
mod intercept;
mod memory;
mod page_loads;
mod page_settings;
mod panels;
mod permissions;
mod profile_windows;
mod scan;
mod scan_analysts;
mod scan_credentials;
mod scan_params;
mod scan_report;
mod scan_summary;
mod setup_host;
mod shell;
mod shot;
mod storage_host;
mod summary_store;
mod trusted_hosts;
mod workflow_agents;

use std::ffi::OsString;
use std::rc::Rc;

use app::{Browser, Launch};
use gpui::{
    App, Application, Bounds, Menu, MenuItem, TitlebarOptions, WindowBounds, WindowOptions, point,
    prelude::*, px, size,
};
use rever_core::address::normalize_address;
use rever_ui_kit::text_input;
use url::Url;

/// macOS's allocator keeps what a thread freed in that thread's own pool, and a browser
/// frees most of a page on other threads than it was made on: after six news sites 200MB
/// sat free but not given back. Its space-efficient mode shares one pool, which held that
/// back to 45MB with page loads no slower. rever is for low memory and many instances, so
/// this mode is the default; it is read when a process starts, so the app starts itself
/// again with it set.
///
/// The one place it costs is a hot per-call allocation loop: the mode returns a freed small
/// block to the kernel instead of caching it, so each free pays a syscall. CanvasKit (Skia
/// on WebGL2 -- the careernote editor) is exactly that: every WebGL uniform upload allocates
/// and frees a small `Vec`, thousands of times a frame, and a steady CanvasKit text animation
/// ran at ~16 FPS with the mode on versus ~44 FPS without (release build; profile pointed at
/// `mach_vm_deallocate` under the uniform `Vec` frees). Such a session can opt into the fast
/// allocator with `REVER_FAST_ALLOCATOR=1`.
#[cfg(target_os = "macos")]
fn start_with_compact_allocator() {
    use std::os::unix::process::CommandExt as _;
    const MODE: &str = "MallocSpaceEfficient";
    // A canvas/WebGL-heavy session can keep the fast allocator at the cost of memory.
    if std::env::var("REVER_FAST_ALLOCATOR").as_deref() == Ok("1") {
        return;
    }
    if std::env::var_os(MODE).is_some() {
        return;
    }
    let Ok(app) = std::env::current_exe() else {
        return;
    };
    // Comes back only when the start failed: the app then runs as it is.
    let _ = std::process::Command::new(app)
        .args(std::env::args_os().skip(1))
        .env(MODE, "1")
        .exec();
}

fn main() {
    #[cfg(target_os = "macos")]
    start_with_compact_allocator();
    // API commands answer and exit before any window opens.
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if let Some(code) = rever_api_export::cli::run(&args, env!("CARGO_PKG_VERSION")) {
        std::process::exit(code);
    }
    // Taken after the allocator re-exec, which would close the lock's descriptor.
    let data_dir = app::data_dir();
    let _instance = match lock_data_dir(&data_dir) {
        Ok(Some(lock)) => Some(lock),
        Ok(None) => {
            eprintln!(
                "[rever] another Rever already uses {}. Exiting.",
                data_dir.display()
            );
            return;
        }
        Err(error) => {
            eprintln!("[rever] cannot lock {}: {error}", data_dir.display());
            None
        }
    };
    // No URL: the app opens what the last run left open.
    let mut url = None;
    let (mut self_check, mut open_panel, mut say) = (None, None, None);
    let mut ui_shot = None;
    for arg in std::env::args().skip(1) {
        if let Some(dir) = arg.strip_prefix("--self-check=") {
            self_check = Some(dir.to_owned());
        } else if let Some(dir) = arg.strip_prefix("--ui-shot=") {
            ui_shot = Some(dir.to_owned());
        } else if let Some(text) = arg.strip_prefix("--say=") {
            say = Some(text.to_owned());
        } else if let Some(name) = arg.strip_prefix("--panel=") {
            // Only known panels: the name is also the chip's element id.
            open_panel = app::all_panels().find(|panel| *panel == name);
        } else {
            url = Some(arg);
        }
    }
    let url = url.map(|url| {
        Url::parse(&normalize_address(&url)).expect("the URL argument is not a valid URL")
    });
    let launch = Launch {
        url,
        open_panel,
        self_check,
        say,
        ui_shot,
    };

    Application::with_platform(Rc::new(gpui_platform_macos::MacPlatform::new(false)))
        .with_assets(shell::Assets)
        .run(move |cx: &mut App| {
            text_input::bind_keys(cx);
            shell::shortcuts::bind_keys(cx);
            // A native menu bar so the view toggles have real macOS key equivalents:
            // AppKit matches those before the key reaches the focused view, so Cmd+Shift+B
            // toggles the bookmark bar even when the key would otherwise be swallowed
            // before GPUI dispatches it. The equivalents are taken from the keymap bound
            // just above, so this must run after `bind_keys`.
            cx.set_menus(vec![
                Menu {
                    name: "Rever".into(),
                    items: vec![
                        MenuItem::action("Hide Rever", shell::shortcuts::Hide),
                        MenuItem::action("Quit Rever", shell::shortcuts::Quit),
                    ],
                    disabled: false,
                },
                Menu {
                    name: "View".into(),
                    items: vec![
                        MenuItem::action("Show Bookmarks Bar", shell::shortcuts::ToggleBookmarks),
                        MenuItem::action("Show Memory and FPS", shell::shortcuts::ToggleMemory),
                    ],
                    disabled: false,
                },
            ]);
            // There is one window: closing it (the red button) ends the app, and Cmd+Q
            // ends it wherever the focus is, even when nothing has it.
            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit();
                }
            })
            .detach();
            cx.on_action(|_: &shell::shortcuts::Quit, cx| cx.quit());
            #[cfg(target_os = "macos")]
            set_dock_icon();
            // A --self-check run reads pixels from the engine surface, not the window, so
            // put its window far offscreen to keep it off the screen of whoever is at the
            // machine. A normal run centres as usual.
            let offscreen = launch.self_check.is_some() || launch.ui_shot.is_some();
            shot::OFFSCREEN.store(offscreen, std::sync::atomic::Ordering::Relaxed);
            let bounds = if offscreen {
                Bounds {
                    origin: point(px(-10000.0), px(-10000.0)),
                    size: size(px(1440.0), px(900.0)),
                }
            } else {
                Bounds::centered(None, size(px(1440.0), px(900.0)), cx)
            };
            let window = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    // Chrome's look: no title bar, the traffic lights sit in the tab strip.
                    titlebar: Some(TitlebarOptions {
                        title: None,
                        appears_transparent: true,
                        traffic_light_position: Some(point(
                            px(14.0),
                            px((shell::STRIP_HEIGHT - 12.0) / 2.0),
                        )),
                    }),
                    ..Default::default()
                },
                |window, cx| {
                    let browser = cx.new(|cx| Browser::new(launch, window, cx));
                    cx.new(|_| shell::BrowserWindow(browser))
                },
            );
            // Since GPUI 0.3 the window opens on the next turn of the run loop.
            cx.spawn(async move |cx| {
                window.await.expect("could not open the main window");
                cx.update(|cx| cx.activate(true));
            })
            .detach();
        });
}

/// One app per data folder: a second process on the same folder would share the
/// profile with the first and leave a window revb cannot reach. The kernel drops
/// the lock when the process ends.
fn lock_data_dir(dir: &std::path::Path) -> std::io::Result<Option<std::fs::File>> {
    std::fs::create_dir_all(dir)?;
    let file = std::fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("rever-instance.lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

/// Run from `cargo run` there is no .app bundle, so macOS shows a generic "exec" icon in
/// the Dock. Hand it the app icon instead.
#[cfg(target_os = "macos")]
#[allow(unexpected_cfgs)] // objc 0.2's macros test a cfg newer compilers do not know.
fn set_dock_icon() {
    use objc::runtime::Object;
    use objc::{class, msg_send, sel, sel_impl};
    const ICON: &[u8] = include_bytes!("../../../resources/icon-macos.png");
    unsafe {
        let data: *mut Object =
            msg_send![class!(NSData), dataWithBytes: ICON.as_ptr() length: ICON.len()];
        let image: *mut Object = msg_send![class!(NSImage), alloc];
        let image: *mut Object = msg_send![image, initWithData: data];
        if image.is_null() {
            return;
        }
        let app: *mut Object = msg_send![class!(NSApplication), sharedApplication];
        let () = msg_send![app, setApplicationIconImage: image];
    }
}

#[cfg(test)]
mod instance_lock_tests {
    use super::lock_data_dir;

    #[test]
    fn a_second_app_on_the_same_data_dir_is_refused_until_the_first_ends() {
        let dir = std::env::temp_dir().join(format!("rever-lock-{}", std::process::id()));
        let first = lock_data_dir(&dir).unwrap().unwrap();
        assert!(lock_data_dir(&dir).unwrap().is_none());
        // Not by closing the file: a process that another test is starting holds a copy of
        // it for a moment, and the lock lives as long as the last copy.
        first.unlock().unwrap();
        assert!(lock_data_dir(&dir).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
