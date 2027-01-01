//! Secrets of the user in the Credential Manager of Windows, which encrypts them for this user
//! and shows them in the Control Panel.

use std::io;
use std::ptr::{null_mut, slice_from_raw_parts};

use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};

use crate::windows_rights::{succeeded, wide};

/// The secret saved under `name`, if there is one.
pub fn read(name: &str) -> Option<String> {
    let name = wide(name.as_ref());
    let mut found = null_mut();
    // SAFETY: the name ends in a zero. What was found is as long as it says, and is freed after
    // it was copied.
    unsafe {
        if CredReadW(name.as_ptr(), CRED_TYPE_GENERIC, 0, &mut found) == 0 {
            return None;
        }
        let secret = slice_from_raw_parts(
            (*found).CredentialBlob.cast_const(),
            (*found).CredentialBlobSize as usize,
        );
        // A secret without a byte has no address.
        let secret = secret.as_ref().map(<[u8]>::to_vec);
        CredFree(found.cast());
        String::from_utf8(secret?).ok()
    }
}

/// Saves `secret` under `name`, in the place of the one that is there.
pub fn save(name: &str, secret: &str) -> io::Result<()> {
    let mut name = wide(name.as_ref());
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: name.as_mut_ptr(),
        CredentialBlobSize: u32::try_from(secret.len()).unwrap_or(u32::MAX),
        CredentialBlob: secret.as_ptr().cast_mut(),
        // On this computer, and not on the others of a company.
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        ..CREDENTIALW::default()
    };
    // SAFETY: the name ends in a zero, and the call reads both texts and changes neither.
    succeeded(unsafe { CredWriteW(&credential, 0) })
}

/// Removes what is saved under `name`.
pub fn remove(name: &str) -> io::Result<()> {
    let name = wide(name.as_ref());
    // SAFETY: the name ends in a zero.
    succeeded(unsafe { CredDeleteW(name.as_ptr(), CRED_TYPE_GENERIC, 0) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_read_as_it_was_saved_until_it_is_removed() {
        let name = format!("rever-test/{}", std::process::id());
        assert_eq!(read(&name), None);
        for secret in ["sk-first_1", "sk-second_2"] {
            save(&name, secret).unwrap();
            assert_eq!(read(&name).as_deref(), Some(secret));
        }
        assert_eq!(read(&format!("{name}0")), None);
        remove(&name).unwrap();
        assert_eq!(read(&name), None);
        assert!(remove(&name).is_err());
    }
}
