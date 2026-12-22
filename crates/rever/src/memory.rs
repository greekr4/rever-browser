//! The development build's memory overlay: what the process holds, sampled every
//! second, so growth shows while the app is being worked on.

use std::collections::VecDeque;

/// One sample a second: the overlay's graph covers the last two minutes.
const KEPT: usize = 120;

/// The memory samples of this run.
#[derive(Default)]
pub struct MemoryWatch {
    samples: VecDeque<u64>,
    peak: u64,
}

impl MemoryWatch {
    pub fn record(&mut self, bytes: u64) {
        if self.samples.len() == KEPT {
            self.samples.pop_front();
        }
        self.samples.push_back(bytes);
        self.peak = self.peak.max(bytes);
    }

    /// The newest sample; `None` before the first one (and always in a release build).
    pub fn latest(&self) -> Option<u64> {
        self.samples.back().copied()
    }

    pub fn peak(&self) -> u64 {
        self.peak
    }

    /// Each kept sample as a share (0..1) of the highest of them, oldest first.
    pub fn bars(&self) -> Vec<f32> {
        let most = self.samples.iter().copied().max().unwrap_or(0).max(1);
        self.samples
            .iter()
            .map(|sample| *sample as f32 / most as f32)
            .collect()
    }
}

/// `1,234MB`: whole megabytes with thousands separators.
pub fn megabytes(bytes: u64) -> String {
    let digits = (bytes / (1024 * 1024)).to_string();
    let mut text = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text + "MB"
}

/// What the page at `url` holds, out of Servo's memory report: each entry is a label
/// `url(a, b)` naming the documents measured together, and their bytes. `None` when
/// the report has nothing for the page.
pub fn page_bytes(report: &[(String, u64)], url: &str) -> Option<u64> {
    // shortcut: tabs that share a script thread, or show the same address, each count
    // the shared bytes in full, and layout is reported under the address the page was
    // opened at. Give reports a tab id in the Servo patch when exact numbers matter.
    let mut sizes = report
        .iter()
        .filter(|(label, _)| {
            label
                .strip_prefix("url(")
                .and_then(|label| label.strip_suffix(')'))
                .is_some_and(|urls| urls.split(", ").any(|one| one == url))
        })
        .map(|(_, bytes)| *bytes)
        .peekable();
    sizes.peek().is_some().then(|| sizes.sum())
}

/// Hand the allocator's free pages back to the system. What a page freed when it was
/// left otherwise stays in the process's footprint: after a walk through a few news
/// sites that was most of it.
#[cfg(target_os = "macos")]
pub fn release_unused() {
    unsafe extern "C" {
        fn malloc_zone_pressure_relief(zone: *mut libc::c_void, goal: usize) -> usize;
    }
    // SAFETY: a null zone means every zone, and a goal of zero means all that can go.
    unsafe {
        malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
    }
}

#[cfg(not(target_os = "macos"))]
pub fn release_unused() {}

/// How low the system is on memory, as macOS reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pressure {
    Warn,
    Critical,
}

/// A memory pressure event's level: `DISPATCH_MEMORYPRESSURE_WARN` (2) and
/// `DISPATCH_MEMORYPRESSURE_CRITICAL` (4). Back to normal (1) asks nothing.
fn pressure_of(level: usize) -> Option<Pressure> {
    if level & 4 != 0 {
        Some(Pressure::Critical)
    } else if level & 2 != 0 {
        Some(Pressure::Warn)
    } else {
        None
    }
}

/// Call `on` from a system queue each time macOS reports memory pressure, for as
/// long as the process runs.
#[cfg(target_os = "macos")]
pub fn watch_pressure(on: impl Fn(Pressure) + Send + Sync + 'static) {
    let on: std::sync::Arc<dyn Fn(Pressure) + Send + Sync> = std::sync::Arc::new(on);
    #[cfg(feature = "test-hooks")]
    watch_test_pressure(on.clone());
    // SAFETY: the memory pressure source type with its warn and critical mask.
    unsafe {
        dispatch::watch(&dispatch::_dispatch_source_type_memorypressure, 2 | 4, on);
    }
}

/// The libdispatch calls behind [`watch_pressure`].
#[cfg(target_os = "macos")]
mod dispatch {
    use super::{Pressure, pressure_of};
    use libc::{c_void, uintptr_t};
    use std::sync::Arc;

    #[repr(C)]
    pub(super) struct SourceType([u8; 0]);

    unsafe extern "C" {
        pub(super) static _dispatch_source_type_memorypressure: SourceType;
        #[cfg(test)]
        pub(super) static _dispatch_source_type_data_or: SourceType;
        #[cfg(test)]
        pub(super) fn dispatch_source_merge_data(source: *mut c_void, value: uintptr_t);
        fn dispatch_get_global_queue(identifier: isize, flags: uintptr_t) -> *mut c_void;
        fn dispatch_source_create(
            kind: *const SourceType,
            handle: uintptr_t,
            mask: uintptr_t,
            queue: *mut c_void,
        ) -> *mut c_void;
        fn dispatch_source_get_data(source: *mut c_void) -> uintptr_t;
        fn dispatch_set_context(object: *mut c_void, context: *mut c_void);
        fn dispatch_source_set_event_handler_f(
            source: *mut c_void,
            handler: extern "C" fn(*mut c_void),
        );
        fn dispatch_resume(object: *mut c_void);
    }

    struct Watch {
        source: *mut c_void,
        on: Arc<dyn Fn(Pressure) + Send + Sync>,
    }

    extern "C" fn fired(context: *mut c_void) {
        // SAFETY: the context is the leaked `Watch` set below, alive for the process.
        let watch = unsafe { &*context.cast::<Watch>() };
        // SAFETY: the source is the one this handler is installed on.
        let level = unsafe { dispatch_source_get_data(watch.source) };
        if let Some(pressure) = pressure_of(level) {
            (watch.on)(pressure);
        }
    }

    /// A source of `kind` on a global queue that hands each event's level to `on`;
    /// the source and its context are never freed. Null when none could be made.
    ///
    /// # Safety
    /// `kind` and `mask` must make a source whose data is a pressure level.
    pub(super) unsafe fn watch(
        kind: *const SourceType,
        mask: uintptr_t,
        on: Arc<dyn Fn(Pressure) + Send + Sync>,
    ) -> *mut c_void {
        // SAFETY: plain libdispatch calls on a source made here.
        unsafe {
            let source = dispatch_source_create(kind, 0, mask, dispatch_get_global_queue(0, 0));
            if source.is_null() {
                return source;
            }
            let watch = Box::into_raw(Box::new(Watch { source, on }));
            dispatch_set_context(source, watch.cast());
            dispatch_source_set_event_handler_f(source, fired);
            dispatch_resume(source);
            source
        }
    }
}

/// Test hook: macOS sends memory pressure only when it is real, or simulated by root.
/// A harness build reads the file `REVER_TEST_PRESSURE_FILE` names once a second and
/// hands `warn` or `critical` written there to `on`, then removes the file.
#[cfg(all(target_os = "macos", feature = "test-hooks"))]
fn watch_test_pressure(on: std::sync::Arc<dyn Fn(Pressure) + Send + Sync>) {
    let Some(path) = std::env::var_os("REVER_TEST_PRESSURE_FILE") else {
        return;
    };
    let _ = std::thread::Builder::new()
        .name("test-pressure".to_owned())
        .spawn(move || {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                let _ = std::fs::remove_file(&path);
                match text.trim() {
                    "warn" => on(Pressure::Warn),
                    "critical" => on(Pressure::Critical),
                    _ => {}
                }
            }
        });
}

#[cfg(not(target_os = "macos"))]
pub fn watch_pressure(_on: impl Fn(Pressure) + Send + Sync + 'static) {}

/// The memory this process holds, as Activity Monitor's "Memory" column counts it.
#[cfg(target_os = "macos")]
pub fn footprint() -> Option<u64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage_info_v2>::uninit();
    // SAFETY: the buffer is the struct the V2 flavor fills, and it is read only when
    // the call reports success.
    unsafe {
        let filled = libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V2,
            usage.as_mut_ptr().cast(),
        );
        (filled == 0).then(|| usage.assume_init().ri_phys_footprint)
    }
}

#[cfg(not(target_os = "macos"))]
pub fn footprint() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn megabytes_are_grouped_by_thousands() {
        assert_eq!(megabytes(0), "0MB");
        assert_eq!(megabytes(999 * 1024 * 1024), "999MB");
        assert_eq!(megabytes(1234 * 1024 * 1024), "1,234MB");
        assert_eq!(megabytes(1_234_567 * 1024 * 1024), "1,234,567MB");
    }

    #[test]
    fn peak_stays_and_graph_scales_only_recent_samples_to_largest() {
        let mut watch = MemoryWatch::default();
        assert_eq!(watch.latest(), None);
        watch.record(400);
        for _ in 0..KEPT {
            watch.record(100);
        }
        watch.record(200);
        // 오래된 400은 그래프에서 빠졌지만 최고값으로는 남는다.
        assert_eq!((watch.latest(), watch.peak()), (Some(200), 400));
        let bars = watch.bars();
        assert_eq!(bars.len(), KEPT);
        assert_eq!((bars[0], bars[KEPT - 1]), (0.5, 1.0));
    }

    fn report() -> Vec<(String, u64)> {
        [
            ("url(https://a.test/)", 100),
            ("url(https://a.test/)", 20),
            // 한 스크립트 스레드를 같이 쓰는 문서들은 한 라벨에 묶여 온다.
            ("url(https://a.test/, https://a.test/frame)", 3),
            ("url(https://b.test/)", 7000),
        ]
        .map(|(label, bytes)| (label.to_owned(), bytes))
        .to_vec()
    }

    #[test]
    fn sums_sizes_of_labels_containing_page() {
        assert_eq!(page_bytes(&report(), "https://a.test/"), Some(123));
    }

    #[test]
    fn does_not_count_other_page_sharing_only_url_prefix() {
        assert_eq!(page_bytes(&report(), "https://a.test/frame"), Some(3));
    }

    #[test]
    fn pressure_levels_map_to_warn_and_critical_and_normal_asks_nothing() {
        assert_eq!(pressure_of(1), None);
        assert_eq!(pressure_of(2), Some(Pressure::Warn));
        assert_eq!(pressure_of(4), Some(Pressure::Critical));
        // Coalesced events carry both bits: the worse one counts.
        assert_eq!(pressure_of(2 | 4), Some(Pressure::Critical));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_dispatch_source_hands_each_level_to_the_watcher() {
        let (sender, levels) = std::sync::mpsc::channel();
        // The memory pressure source fires only under real pressure: a source of
        // merged data goes through the same handler.
        // SAFETY: a data-or source carries whatever is merged into it.
        let source = unsafe {
            dispatch::watch(
                &dispatch::_dispatch_source_type_data_or,
                0,
                std::sync::Arc::new(move |pressure| {
                    let _ = sender.send(pressure);
                }),
            )
        };
        assert!(!source.is_null());
        let wait = std::time::Duration::from_secs(5);
        for (level, pressure) in [(4, Pressure::Critical), (2, Pressure::Warn)] {
            // SAFETY: the source made above, which is never freed.
            unsafe { dispatch::dispatch_source_merge_data(source, level) };
            assert_eq!(levels.recv_timeout(wait), Ok(pressure));
        }
    }

    #[test]
    fn page_missing_from_report_has_no_value() {
        assert_eq!(page_bytes(&report(), "https://c.test/"), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reads_this_process_memory() {
        assert!(footprint().is_some_and(|bytes| bytes > 1024 * 1024));
    }
}
