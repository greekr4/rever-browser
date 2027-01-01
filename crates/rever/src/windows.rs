//! What only the Windows program needs at its start.

use std::fs::File;
use std::io;
use std::os::windows::io::IntoRawHandle;
use std::path::Path;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_CHAR, GetFileType};
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, STD_ERROR_HANDLE, SetStdHandle,
};

/// A program without a console says its errors to nobody, so they go into `rever.log` in the
/// data folder, a new one at each start. Whoever starts Rever with a place for them keeps it.
///
/// `made_private`: how it went to close the folder to everybody else.
pub(crate) fn open_log(data_dir: &Path, made_private: io::Result<bool>) {
    // SAFETY: the file stays open until the process ends, as what stands for stderr has to.
    unsafe {
        if is_unread(GetStdHandle(STD_ERROR_HANDLE))
            && let Ok(log) = File::create(data_dir.join("rever.log"))
        {
            SetStdHandle(STD_ERROR_HANDLE, log.into_raw_handle());
        }
    }
    eprintln!("[rever] version {}", env!("CARGO_PKG_VERSION"));
    let folder = data_dir.display();
    match made_private {
        Ok(true) => {}
        Ok(false) => eprintln!(
            "[rever] {folder} was there before, with other files in it or of another owner. Its \
             rights are left as they are: see who can read it, the logins are kept there"
        ),
        Err(error) => eprintln!("[rever] cannot close {folder} to other users: {error}"),
    }
}

/// Whether nobody reads this output: there is none, or it is the NUL that `revb` gives a Rever
/// it starts, which is a device and no console.
fn is_unread(output: HANDLE) -> bool {
    // SAFETY: a handle of this process, or none, and a number of ours.
    unsafe {
        output.is_null()
            || GetFileType(output) == FILE_TYPE_CHAR && GetConsoleMode(output, &mut 0) == 0
    }
}
