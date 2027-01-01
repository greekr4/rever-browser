//! The window system GPUI draws on, and the key of its shortcuts.

use std::rc::Rc;

use gpui::{Action, App, KeyBinding, KeyBindingContextPredicate};

/// The key of most shortcuts, as a text names it.
pub const SECONDARY: &str = if cfg!(target_os = "macos") {
    "Cmd"
} else {
    "Ctrl"
};

/// The one of the system this is built for.
pub fn platform() -> Rc<dyn gpui::Platform> {
    #[cfg(target_os = "macos")]
    return Rc::new(gpui_platform_macos::MacPlatform::new(false));
    #[cfg(target_os = "windows")]
    return Rc::new(
        gpui_platform_windows::WindowsPlatform::new(false).expect("could not open a window"),
    );
}

/// [`KeyBinding::new`] for keys with `secondary-`: Cmd on macOS and Ctrl elsewhere.
pub fn binding(
    keys: &'static str,
    action: impl Action,
    context: Option<&'static str>,
    cx: &App,
) -> KeyBinding {
    let context = context.map(|context| {
        Rc::new(KeyBindingContextPredicate::parse(context).expect("not a key context"))
    });
    KeyBinding::load(keys, Box::new(action), context, false, None, cx).expect("not a shortcut")
}
