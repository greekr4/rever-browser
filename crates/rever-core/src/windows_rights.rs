//! Who may reach what Rever makes on Windows. What a mode says on Unix, an access list says
//! here: the user, and SYSTEM and Administrators as for every folder of a user.

use std::ffi::c_void;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorDacl,
    GetTokenInformation, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID,
    SECURITY_ATTRIBUTES, TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TokenOwner, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::paths::{INSTANCE_LOCK, LAUNCH_LOCK};

/// What Windows hands out and wants back through `LocalFree`.
struct Local(*mut c_void);

// SAFETY: the memory belongs to the process and not to a thread, and only its owner frees it.
unsafe impl Send for Local {}

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a call that says to free it so, and is freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// An access list for what is about to be made, in the words of Windows (SDDL).
pub struct Rights(Local);

impl Rights {
    pub fn read(sddl: &str) -> io::Result<Self> {
        let mut descriptor = null_mut();
        // SAFETY: the text ends in a zero, and the answer goes into a pointer of ours.
        let read = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(sddl.as_ref()).as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        succeeded(read)?;
        Ok(Self(Local(descriptor)))
    }

    /// For a call that makes something. It points into `self`, and no child inherits what is made.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: 0,
        }
    }
}

/// The user of this process, as Windows writes it: `S-1-5-21-...`.
pub fn user() -> io::Result<String> {
    // SAFETY: this handle of the process itself needs no closing.
    user_of(unsafe { GetCurrentProcess() })
}

/// The user of a process that was opened for questions.
pub fn user_of(process: HANDLE) -> io::Result<String> {
    of_token(process, TokenUser)
}

fn of_token(process: HANDLE, what: TOKEN_INFORMATION_CLASS) -> io::Result<String> {
    let mut token = null_mut();
    // SAFETY: the answer goes into a handle of ours, which is closed when it is dropped.
    let token = unsafe {
        succeeded(OpenProcessToken(process, TOKEN_QUERY, &mut token))?;
        OwnedHandle::from_raw_handle(token)
    };
    // A user and an owner are both a pointer to an id, and the id behind it: 84 bytes at most.
    let mut answer = [0_usize; 32];
    // SAFETY: the buffer is as long as it says and aligned for a pointer. What the call wrote
    // starts with a pointer into that buffer.
    unsafe {
        succeeded(GetTokenInformation(
            token.as_raw_handle(),
            what,
            answer.as_mut_ptr().cast(),
            size_of_val(&answer) as u32,
            &mut 0,
        ))?;
        text_of(answer[0] as PSID)
    }
}

/// # Safety
/// `id` points to an id of Windows.
unsafe fn text_of(id: PSID) -> io::Result<String> {
    let mut text = null_mut();
    // SAFETY: the caller vouches for `id`; the text ends in a zero and is ours to free.
    unsafe {
        succeeded(ConvertSidToStringSidW(id, &mut text))?;
        let freed = Local(text.cast());
        let length = (0..).take_while(|at| *text.add(*at) != 0).count();
        let said = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        drop(freed);
        Ok(said)
    }
}

/// Makes `folder` for the user alone. Whatever is made in it gets the same rights.
///
/// One that is there keeps its rights, unless it is the user's own and holds nothing or what
/// Rever keeps: somebody chose those rights, for files Rever knows nothing of. `false` then.
pub fn make_private(folder: &Path) -> io::Result<bool> {
    let user = user()?;
    let rights = Rights::read(&format!(
        "O:{user}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})"
    ))?;
    if let Some(above) = folder.parent() {
        std::fs::create_dir_all(above)?;
    }
    let name = wide(folder.as_os_str());
    // SAFETY: the name ends in a zero, and `rights` outlives the call.
    let made = unsafe { CreateDirectoryW(name.as_ptr(), &rights.attributes()) };
    match succeeded(made) {
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        made => return made.map(|()| true),
    }
    if !is_own(&name)? || !is_empty_or_ours(folder)? {
        return Ok(false);
    }
    let mut list: *mut ACL = null_mut();
    // SAFETY: `list` points into `rights`, which outlives both calls.
    let error = unsafe {
        succeeded(GetSecurityDescriptorDacl(
            rights.0.0, &mut 0, &mut list, &mut 0,
        ))?;
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            list,
            null(),
        )
    };
    no_error(error).map(|()| true)
}

/// Whether nobody but the user, SYSTEM and the administrators owns `path` or is on its access
/// list. An entry nobody here knows counts as somebody else.
pub fn is_for_user_alone(path: &Path) -> io::Result<bool> {
    const ALLOWS: u8 = 0;
    const DENIES: u8 = 1;
    let user = user()?;
    // SAFETY: each caller below hands over an id that Windows wrote.
    let ours = |id: PSID| -> io::Result<bool> {
        let id = unsafe { text_of(id) }?;
        Ok(id == user || ["S-1-5-18", "S-1-5-32-544"].contains(&id.as_str()))
    };
    let name = wide(path.as_os_str());
    let (mut owner, mut list, mut descriptor) = (null_mut(), null_mut(), null_mut());
    // SAFETY: the name ends in a zero. `owner`, `list` and its entries point into the
    // descriptor, which is freed after they were read.
    unsafe {
        no_error(GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut list,
            null_mut(),
            &mut descriptor,
        ))?;
        let _freed = Local(descriptor);
        // Without a list everybody may do everything.
        if !ours(owner)? || list.is_null() {
            return Ok(false);
        }
        for at in 0..(*list).AceCount {
            let mut entry = null_mut();
            succeeded(GetAce(list, at.into(), &mut entry))?;
            let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
            match (*entry).Header.AceType {
                DENIES => {}
                ALLOWS if ours((&raw mut (*entry).SidStart).cast())? => {}
                _ => return Ok(false),
            }
        }
    }
    Ok(true)
}

/// Whether what this process makes would have the owner that `name` has.
fn is_own(name: &[u16]) -> io::Result<bool> {
    let (mut owner, mut descriptor) = (null_mut(), null_mut());
    // SAFETY: the name ends in a zero. `owner` points into the descriptor, which is freed after
    // it was read.
    let owner = unsafe {
        no_error(GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        ))?;
        let _freed = Local(descriptor);
        text_of(owner)?
    };
    // SAFETY: as in `user`. What an administrator makes belongs to all administrators.
    let ours = of_token(unsafe { GetCurrentProcess() }, TokenOwner)?;
    Ok(owner == ours || owner == user()?)
}

/// The lock of revb says that revb made the folder only where nothing else lies in it.
fn is_empty_or_ours(folder: &Path) -> io::Result<bool> {
    if folder.join(INSTANCE_LOCK).exists() {
        return Ok(true);
    }
    for file in std::fs::read_dir(folder)? {
        if file?.file_name() != LAUNCH_LOCK {
            return Ok(false);
        }
    }
    Ok(true)
}

/// A new file at `path` that the user alone can open. Fails when something is there.
pub fn new_private_file(path: &Path) -> io::Result<File> {
    let user = user()?;
    let rights = Rights::read(&format!("O:{user}D:P(A;;FA;;;{user})"))?;
    // SAFETY: the name ends in a zero, `rights` outlives the call, and the handle is checked
    // before it is owned.
    unsafe {
        let file = CreateFileW(
            wide(path.as_os_str()).as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &rights.attributes(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        );
        if file == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(File::from_raw_handle(file))
    }
}

pub(crate) fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

pub(crate) fn succeeded(answer: i32) -> io::Result<()> {
    if answer == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn no_error(error: u32) -> io::Result<()> {
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::Command;

    use super::*;

    /// A folder of a test, beside which nothing lies. Everybody may read in it.
    fn open_to_all(label: &str) -> PathBuf {
        let folder =
            std::env::temp_dir().join(format!("rever-rights-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        // By its id: the name of the group depends on the language of Windows.
        icacls(&folder, &["/grant", "*S-1-1-0:(OI)(CI)R"]);
        folder
    }

    fn icacls(path: &Path, arguments: &[&str]) -> String {
        let said = Command::new("icacls")
            .arg(path)
            .args(arguments)
            .output()
            .unwrap();
        assert!(said.status.success(), "{said:?}");
        String::from_utf8_lossy(&said.stdout).into_owned()
    }

    /// Who is on the access list of `path`: as many lines as the first answer has, without the
    /// two at the end that count the files.
    fn readers(path: &Path) -> Vec<String> {
        let said = icacls(path, &[]);
        let said = said.replace(&path.display().to_string(), "");
        let lines = said
            .lines()
            .map(str::trim)
            .filter(|line| line.contains(":("));
        lines.map(str::to_owned).collect()
    }

    fn everybody_reads(path: &Path) -> bool {
        // The one of the three names that is left: Everyone.
        let found = icacls(path, &["/findsid", "*S-1-1-0"]);
        found
            .lines()
            .any(|line| line.contains(&path.display().to_string()))
    }

    #[test]
    fn a_new_folder_and_what_is_made_in_it_are_for_the_user_alone() {
        let outside = open_to_all("new");
        let folder = outside.join("deep").join("rever");
        assert!(make_private(&folder).unwrap());
        let file = folder.join("sub").join("cookie_jar.json");
        std::fs::create_dir(folder.join("sub")).unwrap();
        std::fs::write(&file, "x").unwrap();
        assert!(everybody_reads(&outside.join("deep")));
        assert!(!is_for_user_alone(&outside.join("deep")).unwrap());
        for path in [&folder, &file] {
            assert!(is_for_user_alone(path).unwrap());
            assert!(!everybody_reads(path), "{:?}", readers(path));
            assert_eq!(readers(path).len(), 3, "{:?}", readers(path));
        }
        std::fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn a_folder_rever_used_or_that_is_empty_is_closed_with_what_is_in_it() {
        // The last one is what `revb` leaves before it starts Rever.
        for file in [None, Some(INSTANCE_LOCK), Some(LAUNCH_LOCK)] {
            let folder = open_to_all("used");
            if let Some(file) = file {
                std::fs::write(folder.join(file), "x").unwrap();
            }
            assert!(make_private(&folder).unwrap());
            for path in std::iter::once(folder.clone()).chain(file.map(|file| folder.join(file))) {
                assert!(!everybody_reads(&path), "{:?}", readers(&path));
            }
            std::fs::remove_dir_all(folder).unwrap();
        }
    }

    #[test]
    fn a_folder_with_other_files_or_of_another_owner_keeps_its_rights() {
        let full = open_to_all("full");
        std::fs::write(full.join("holiday.jpg"), "x").unwrap();
        // Any program can have asked `revb` for this folder: its lock says nothing of the rest.
        std::fs::write(full.join(LAUNCH_LOCK), "").unwrap();
        assert!(!make_private(&full).unwrap());
        assert!(everybody_reads(&full));
        std::fs::remove_dir_all(full).unwrap();

        let foreign = open_to_all("foreign");
        // SYSTEM. Only an administrator can give a folder away.
        icacls(&foreign, &["/setowner", "*S-1-5-18"]);
        assert!(!make_private(&foreign).unwrap());
        assert!(everybody_reads(&foreign));
        std::fs::remove_dir_all(foreign).unwrap();
    }
}
