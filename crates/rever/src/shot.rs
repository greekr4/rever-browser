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

use core_graphics::geometry::{CGPoint, CGRect, CGSize};
use core_graphics::window::{
    create_image, kCGWindowImageBoundsIgnoreFraming, kCGWindowImageShouldBeOpaque,
    kCGWindowListOptionIncludingWindow,
};
use image::{Rgba, RgbaImage};

/// The window number of our main (frontmost own) window, via AppKit.
#[cfg(target_os = "macos")]
#[allow(unexpected_cfgs)]
fn main_window_number() -> Option<i64> {
    use objc::runtime::Object;
    use objc::{class, msg_send, sel, sel_impl};
    unsafe {
        let app: *mut Object = msg_send![class!(NSApplication), sharedApplication];
        let windows: *mut Object = msg_send![app, windows];
        let count: usize = msg_send![windows, count];
        // The largest window is the main content window (GPUI opens one).
        let mut best: Option<(i64, f64)> = None;
        for index in 0..count {
            let window: *mut Object = msg_send![windows, objectAtIndex: index];
            if window.is_null() {
                continue;
            }
            let number: i64 = msg_send![window, windowNumber];
            let frame: core_graphics::geometry::CGRect = msg_send![window, frame];
            let area = frame.size.width * frame.size.height;
            if best.is_none_or(|(_, b)| area > b) {
                best = Some((number, area));
            }
        }
        best.map(|(number, _)| number)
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

#[cfg(not(target_os = "macos"))]
pub fn capture_main_window(_path: &Path) -> Result<(), String> {
    Err("window capture is only implemented on macOS".to_owned())
}

#[cfg(not(target_os = "macos"))]
pub fn capture_window_titled(_path: &Path, _title: &str) -> Result<(), String> {
    Err("window capture is only implemented on macOS".to_owned())
}
