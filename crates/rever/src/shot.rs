//! Capture this process's own window to a PNG, for the headless `--ui-shot`
//! preview mode. It reads the window server's backing store with
//! `CGWindowListCreateImage`, so it works even with the window placed far
//! offscreen (as `--ui-shot` does) and never touches the keyboard, the pointer,
//! or whatever is on the visible screen.

use std::path::Path;
use std::sync::atomic::AtomicBool;

/// Set by `--ui-shot` and `--self-check`: every window the app opens then stays far
/// offscreen and does not take the focus, so nothing shows on the screen.
pub static OFFSCREEN: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "macos")]
use core_graphics::geometry::{CGPoint, CGRect, CGSize};
#[cfg(target_os = "macos")]
use core_graphics::window::{
    create_image, kCGWindowImageBoundsIgnoreFraming, kCGWindowImageShouldBeOpaque,
    kCGWindowListOptionIncludingWindow,
};
#[cfg(target_os = "macos")]
use image::{Rgba, RgbaImage};

/// Our main (frontmost own) window, via AppKit.
#[cfg(target_os = "macos")]
#[allow(unexpected_cfgs)]
fn main_window() -> Option<*mut objc::runtime::Object> {
    use objc::runtime::Object;
    use objc::{class, msg_send, sel, sel_impl};
    unsafe {
        let app: *mut Object = msg_send![class!(NSApplication), sharedApplication];
        let windows: *mut Object = msg_send![app, windows];
        let count: usize = msg_send![windows, count];
        // The largest window is the main content window (GPUI opens one).
        let mut best: Option<(*mut Object, f64)> = None;
        for index in 0..count {
            let window: *mut Object = msg_send![windows, objectAtIndex: index];
            if window.is_null() {
                continue;
            }
            let frame: core_graphics::geometry::CGRect = msg_send![window, frame];
            let area = frame.size.width * frame.size.height;
            if best.is_none_or(|(_, b)| area > b) {
                best = Some((window, area));
            }
        }
        best.map(|(window, _)| window)
    }
}

/// The window number of that window.
#[cfg(target_os = "macos")]
#[allow(unexpected_cfgs)]
fn main_window_number() -> Option<i64> {
    use objc::{msg_send, sel, sel_impl};
    main_window().map(|window| unsafe { msg_send![window, windowNumber] })
}

/// A step of a drag with the left button for [`send_mouse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MouseStep {
    Down,
    Drag,
    Up,
}

/// Gives our window a left mouse event the way AppKit does: an `NSEvent` passed to
/// `sendEvent:`. `x` and `y` are points from the top left of the window content. The
/// pointer and the screen are not touched and the window may be far offscreen.
///
/// Call it outside any update of the app: the window answers by calling back in.
#[cfg(target_os = "macos")]
#[allow(unexpected_cfgs)]
pub fn send_mouse(step: MouseStep, x: f64, y: f64) {
    use objc::runtime::Object;
    use objc::{class, msg_send, sel, sel_impl};
    let Some(window) = main_window() else {
        return;
    };
    // NSEventTypeLeftMouseDown and NSEventTypeLeftMouseDragged and NSEventTypeLeftMouseUp.
    let kind: u64 = match step {
        MouseStep::Down => 1,
        MouseStep::Drag => 6,
        MouseStep::Up => 2,
    };
    unsafe {
        let view: *mut Object = msg_send![window, contentView];
        let frame: CGRect = msg_send![view, frame];
        // AppKit counts up from the bottom of the window.
        let location = CGPoint::new(x, frame.size.height - y);
        let process: *mut Object = msg_send![class!(NSProcessInfo), processInfo];
        let now: f64 = msg_send![process, systemUptime];
        let number: i64 = msg_send![window, windowNumber];
        let context: *mut Object = std::ptr::null_mut();
        let event: *mut Object = msg_send![class!(NSEvent),
            mouseEventWithType: kind
            location: location
            modifierFlags: 0u64
            timestamp: now
            windowNumber: number
            context: context
            eventNumber: 0i64
            clickCount: 1i64
            pressure: 1.0f32];
        let _: () = msg_send![window, sendEvent: event];
    }
}

/// The window number of our window whose title is `title`, via AppKit.
#[cfg(target_os = "macos")]
#[allow(unexpected_cfgs)]
fn window_titled(title: &str) -> Option<i64> {
    use objc::runtime::Object;
    use objc::{class, msg_send, sel, sel_impl};
    unsafe {
        let app: *mut Object = msg_send![class!(NSApplication), sharedApplication];
        let windows: *mut Object = msg_send![app, windows];
        let count: usize = msg_send![windows, count];
        for index in 0..count {
            let window: *mut Object = msg_send![windows, objectAtIndex: index];
            if window.is_null() {
                continue;
            }
            let name: *mut Object = msg_send![window, title];
            if name.is_null() {
                continue;
            }
            let utf8: *const std::os::raw::c_char = msg_send![name, UTF8String];
            if !utf8.is_null() && std::ffi::CStr::from_ptr(utf8).to_str() == Ok(title) {
                return Some(msg_send![window, windowNumber]);
            }
        }
        None
    }
}

/// `CGRectNull`: the sentinel that tells `CGWindowListCreateImage` to use the
/// window's own bounds. Its origin is infinity, its size zero.
#[cfg(target_os = "macos")]
fn rect_null() -> CGRect {
    CGRect::new(
        &CGPoint::new(f64::INFINITY, f64::INFINITY),
        &CGSize::new(0.0, 0.0),
    )
}

/// Write a PNG of our window to `path`. Returns the error text on failure.
#[cfg(target_os = "macos")]
pub fn capture_main_window(path: &Path) -> Result<(), String> {
    capture(path, main_window_number().ok_or("no window to capture")?)
}

/// Write a PNG of our window titled `title` (a second window, such as the report).
#[cfg(target_os = "macos")]
pub fn capture_window_titled(path: &Path, title: &str) -> Result<(), String> {
    capture(
        path,
        window_titled(title).ok_or("no window with that title")?,
    )
}

#[cfg(target_os = "macos")]
fn capture(path: &Path, window: i64) -> Result<(), String> {
    let window_id = window as u32;
    let image = create_image(
        rect_null(),
        kCGWindowListOptionIncludingWindow,
        window_id,
        kCGWindowImageBoundsIgnoreFraming | kCGWindowImageShouldBeOpaque,
    )
    .ok_or("CGWindowListCreateImage returned nothing")?;

    let (width, height) = (image.width(), image.height());
    let stride = image.bytes_per_row();
    let data = image.data();
    let bytes = data.bytes();
    if bytes.len() < stride * height {
        return Err(format!(
            "short pixel buffer: {} < {}",
            bytes.len(),
            stride * height
        ));
    }
    // CGWindowListCreateImage hands back little-endian 32-bit pixels, so each
    // run of four bytes is B, G, R, A.
    let mut rgba = RgbaImage::new(width as u32, height as u32);
    for (y, row) in bytes.chunks_exact(stride).take(height).enumerate() {
        for (x, pixel) in row.as_chunks::<4>().0.iter().take(width).enumerate() {
            rgba.put_pixel(
                x as u32,
                y as u32,
                Rgba([pixel[2], pixel[1], pixel[0], pixel[3]]),
            );
        }
    }
    rgba.save(path).map_err(|error| error.to_string())
}

/// Only the checks with an offscreen window send one.
#[cfg(not(target_os = "macos"))]
pub fn send_mouse(_step: MouseStep, _x: f64, _y: f64) {}

#[cfg(not(target_os = "macos"))]
pub fn capture_main_window(_path: &Path) -> Result<(), String> {
    Err("window capture is only implemented on macOS".to_owned())
}

#[cfg(not(target_os = "macos"))]
pub fn capture_window_titled(_path: &Path, _title: &str) -> Result<(), String> {
    Err("window capture is only implemented on macOS".to_owned())
}
