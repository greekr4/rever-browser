//! The allocator of the whole process on macOS.
//!
//! macOS's own allocator gives the pages of freed blocks back with `MADV_FREE_REUSABLE`, or
//! leaves it to the kernel to do the same. The kernel of macOS 26.4 sometimes throws such a
//! page away after it was written again, so live memory reads as zeros and the browser dies.
//! jemalloc puts itself in front of that allocator before `main`, for system frameworks too,
//! and unmaps pages instead.

use tikv_jemalloc_sys as _;

/// jemalloc reads this when it starts. Freed pages go back at once: an idle thread would
/// keep them, as jemalloc only looks at their age when that thread allocates.
#[used]
#[unsafe(export_name = "_rjem_malloc_conf")]
static CONF: &[u8; 17] = b"dirty_decay_ms:0\0";

/// Up to 0.3.6 rever started itself again with this variable set, and every program it
/// starts inherits it. When such a version starts this one, start again without it, so
/// that it goes no further.
pub fn drop_inherited_mode() {
    use std::os::unix::process::CommandExt as _;
    const MODE: &str = "MallocSpaceEfficient";
    if std::env::var_os(MODE).is_none() {
        return;
    }
    let Ok(app) = std::env::current_exe() else {
        return;
    };
    // Comes back only when the start failed: the app then runs as it is.
    let _ = std::process::Command::new(app)
        .args(std::env::args_os().skip(1))
        .env_remove(MODE)
        .exec();
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, c_char, c_uint, c_void};

    unsafe extern "C" {
        fn malloc_get_all_zones(
            task: c_uint,
            reader: *const c_void,
            zones: *mut *mut *mut c_void,
            count: *mut c_uint,
        ) -> i32;
        fn malloc_get_zone_name(zone: *mut c_void) -> *const c_char;
    }

    /// jemalloc's own answer for a setting.
    fn setting<T: Default>(name: &CStr) -> T {
        let mut value = T::default();
        let mut size = size_of::<T>();
        // SAFETY: `value` is as large as `size` says, and jemalloc checks that it fits.
        let error = unsafe {
            tikv_jemalloc_sys::mallctl(
                name.as_ptr(),
                (&raw mut value).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        assert_eq!(error, 0, "{name:?}");
        value
    }

    #[test]
    fn jemalloc_serves_the_whole_process() {
        let (mut zones, mut count) = (std::ptr::null_mut(), 0);
        // SAFETY: task 0 asks about this process; the list belongs to the system.
        let first = unsafe {
            assert_eq!(
                malloc_get_all_zones(0, std::ptr::null(), &mut zones, &mut count),
                0
            );
            CStr::from_ptr(malloc_get_zone_name(*zones))
        };
        assert_eq!(first, c"jemalloc_zone");
    }

    /// With other values jemalloc keeps freed pages or gives them back with `madvise`.
    #[test]
    fn freed_pages_are_unmapped_at_once() {
        assert_eq!(setting::<isize>(c"opt.dirty_decay_ms"), 0);
        assert_eq!(setting::<isize>(c"opt.muzzy_decay_ms"), 0);
        assert!(!setting::<bool>(c"opt.retain"));
    }
}
