//! Engine-independent logic for rever. Nothing here knows about Servo or GPUI,
//! so it builds and tests in seconds.

pub mod address;
pub mod approval;
pub mod call_kind;
pub mod endpoint_path;
pub mod har_import;
pub mod input;
pub mod kept_file;
pub mod kept_list;
pub mod paths;
pub mod secret_scan;
pub mod sweep;
pub mod time;
pub mod traffic;
#[cfg(windows)]
pub mod windows_jobs;
#[cfg(windows)]
pub mod windows_keys;
#[cfg(windows)]
pub mod windows_rights;
