//! rever: a GPUI interface around Servo page views.
//!
//! Usage: see `command_line`, and
//!        rever api list <api.json> | rever api call <api.json> <command> [--flag value ...]
//!   api list, api call, api check, api diff, api export
//!                     run an API bundle and exit before any window opens.
//!
//! `app` holds the window's state, `panels` the panel crates' views and what they need
//! from the app, `shell` draws the window.

// No console beside the window: closing it would end Rever before the logins are written.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod agent;
mod agent_acp;
mod agent_api;
#[cfg(target_os = "macos")]
mod allocator;
mod api_keys;
mod app;
mod arriving;
mod bridge;
mod chat_agents;
mod command_line;
mod cookie_import_tool;
mod copy_curl;
mod debug;
mod engine;
mod intercept;
mod memory;
mod page_loads;
#[cfg(test)]
mod page_press_tests;
mod page_settings;
mod panels;
mod permissions;
mod profile_windows;
mod scan;
mod scan_ahead;
mod scan_analysts;
mod scan_credentials;
mod scan_items;
mod scan_params;
mod scan_report;
mod scan_summary;
mod second_start;
mod setup_host;
mod shell;
mod shot;
mod storage_host;
mod summary_store;
mod trusted_hosts;
#[cfg(windows)]
mod windows;
mod workflow_agents;

use std::ffi::OsString;

use app::Browser;
use gpui::{
    App, Application, Bounds, Menu, MenuItem, TitlebarOptions, WindowBounds, WindowOptions, point,
    prelude::*, px, size,
};
use rever_ui_kit::{platform::platform, text_input};

fn main() {
    #[cfg(target_os = "macos")]
    allocator::drop_inherited_mode();
    // Windows has no HOME, and what looks for the Downloads folder asks for it.
    #[cfg(windows)]
    if let (None, Some(home)) = (std::env::var_os("HOME"), std::env::var_os("USERPROFILE")) {
        // SAFETY: no other thread runs yet.
        unsafe { std::env::set_var("HOME", home) };
    }
    // API commands answer and exit before any window opens.
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if let Some(code) = rever_api_export::cli::run(&args, env!("CARGO_PKG_VERSION")) {
        std::process::exit(code);
    }
    // So does a word that asks for no window, before any file of the profile is touched.
    let launch = command_line::read(&args).unwrap_or_else(|answer| answer.give());
    // Taken after the start above, which would close the lock's descriptor.
    let data_dir = app::data_dir();
    // Before the lock, which makes the folder too.
    #[cfg(windows)]
    let made_private = rever_core::windows_rights::make_private(&data_dir);
    let _instance = match second_start::take(&data_dir, &launch, second_start::PATIENCE) {
        second_start::Turn::Mine(lock) => lock,
        second_start::Turn::Shown => return,
        second_start::Turn::NotShown(why) => {
            eprintln!(
                "[rever] another Rever already uses {} and did not take over. Quit it first. ({why})",
                data_dir.display()
            );
            std::process::exit(second_start::NOT_SHOWN);
        }
    };
    #[cfg(windows)]
    windows::open_log(&data_dir, made_private);
    Application::with_platform(platform())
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
            quit_when_told(cx);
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
            // Chrome's look: no title bar, the traffic lights sit in the tab strip. Windows
            // draws no buttons into a strip, so there the window keeps its title bar.
            let titlebar = if cfg!(windows) {
                TitlebarOptions {
                    title: Some("Rever".into()),
                    ..Default::default()
                }
            } else {
                TitlebarOptions {
                    title: None,
                    appears_transparent: true,
                    traffic_light_position: Some(point(
                        px(14.0),
                        px((shell::STRIP_HEIGHT - 12.0) / 2.0),
                    )),
                }
            };
            let window = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: Some(titlebar),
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

/// `kill`, Ctrl-C and a terminal that closes end the app as Cmd+Q does, so that the last
/// changes are written. One that hangs ends all the same.
#[cfg(target_os = "macos")]
fn quit_when_told(cx: &App) {
    use tokio::signal::unix::{SignalKind, signal};
    const PATIENCE: std::time::Duration = std::time::Duration::from_secs(3);
    // Under `nohup` a closing terminal is no reason to end, and it stays so.
    let ignored = |signal: &i32| {
        let mut action = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
        // SAFETY: it only asks for the action, which is plain data and all zero before.
        let action = unsafe {
            libc::sigaction(*signal, std::ptr::null(), action.as_mut_ptr());
            action.assume_init()
        };
        action.sa_sigaction == libc::SIG_IGN
    };
    let mut signals = vec![libc::SIGTERM, libc::SIGINT, libc::SIGHUP];
    signals.retain(|signal| !ignored(signal));
    if signals.is_empty() {
        return;
    }
    let (tell, told) = futures::channel::oneshot::channel::<()>();
    std::thread::spawn(move || -> std::io::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?;
        runtime.block_on(async {
            let signals = signals.into_iter().map(SignalKind::from_raw).map(signal);
            let mut signals: Vec<_> = signals.collect::<std::io::Result<_>>()?;
            let came = signals.iter_mut().map(|signal| Box::pin(signal.recv()));
            futures::future::select_all(came).await;
            std::io::Result::Ok(())
        })?;
        let _ = tell.send(());
        std::thread::sleep(PATIENCE);
        // SAFETY: it ends the process and nothing else.
        unsafe { libc::_exit(128 + libc::SIGTERM) }
    });
    cx.spawn(async move |cx| {
        if told.await.is_ok() {
            cx.update(|cx| cx.quit());
        }
    })
    .detach();
}

/// One app per data folder: a second process on the same folder would share the
/// profile with the first and leave a window revb cannot reach ([`second_start`] says
/// what it does instead). The kernel drops the lock when the process ends.
fn lock_data_dir(dir: &std::path::Path) -> std::io::Result<Option<std::fs::File>> {
    std::fs::create_dir_all(dir)?;
    let file = std::fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(profile_windows::INSTANCE_LOCK))?;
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
