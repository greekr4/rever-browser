//! The files the app keeps for the user in its data folder, saved so that neither a crash
//! nor a full disk nor a file that went bad costs what was there before.
//!
//! A file that is not there holds nothing yet. One that is there and cannot be read is an
//! error: its owner starts empty and says so with the first [`save`], which gives the old
//! file another name instead of taking its place.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;

/// A temporary file this old was left by a crash in the middle of a save.
const LEFT_OVER: Duration = Duration::from_secs(60);

/// What the JSON file holds. `None` when there is no file yet.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Renames a file that could not be read to `<name>.broken-<time>`, in the same folder.
/// Returns that name, or `None` when the file is gone.
pub fn set_aside(path: &Path) -> io::Result<Option<String>> {
    let name = file_name(path)?;
    let mut time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_millis());
    // Never over an earlier one.
    let aside = loop {
        let aside = format!("{name}.broken-{time}");
        if !path.with_file_name(&aside).exists() {
            break aside;
        }
        time += 1;
    };
    match fs::rename(path, path.with_file_name(&aside)) {
        Ok(()) => Ok(Some(aside)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Writes a new file beside `path` and renames it over `path`: whoever reads it, also after
/// a crash, finds all of the old file or all of the new one. The file keeps its rights.
///
/// `unreadable`: the file at `path` could not be read, so it is [`set_aside`] once the new
/// one is written. Returns its new name.
pub fn save(path: &Path, bytes: &[u8], unreadable: bool) -> io::Result<Option<String>> {
    replace(path, bytes, unreadable, None)
}

/// [`save`] for a file with secrets: only the user can read it, whatever its rights were.
pub fn save_private(path: &Path, bytes: &[u8], unreadable: bool) -> io::Result<Option<String>> {
    replace(path, bytes, unreadable, Some(0o600))
}

fn replace(
    path: &Path,
    bytes: &[u8],
    unreadable: bool,
    mode: Option<u32>,
) -> io::Result<Option<String>> {
    static SAVES: AtomicU64 = AtomicU64::new(0);
    // A link stays one: the file it leads to is replaced.
    let target = path.is_symlink().then(|| fs::canonicalize(path));
    let target = target.and_then(Result::ok);
    let path = target.as_deref().unwrap_or(path);
    let name = file_name(path)?;
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder)?;
        remove_left_over(folder, &name);
    }
    // A name of its own, so that two saves at the same time do not write into one file.
    let save = SAVES.fetch_add(1, Ordering::Relaxed);
    let temporary = path.with_file_name(format!("{name}.{}-{save}.tmp", std::process::id()));
    let replaced = || -> io::Result<Option<String>> {
        write(&temporary, bytes, mode.or_else(|| mode_of(path)))?;
        let aside = if unreadable { set_aside(path)? } else { None };
        fs::rename(&temporary, path)?;
        Ok(aside)
    };
    replaced().inspect_err(|_| {
        let _ = fs::remove_file(&temporary);
    })
}

fn file_name(path: &Path) -> io::Result<String> {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "the path names no file"))
}

fn remove_left_over(folder: &Path, name: &str) {
    let prefix = format!("{name}.");
    for file in fs::read_dir(folder).into_iter().flatten().flatten() {
        let temporary = file
            .file_name()
            .to_str()
            .is_some_and(|file| file.starts_with(&prefix) && file.ends_with(".tmp"));
        let age = |file: &fs::DirEntry| file.metadata().ok()?.modified().ok()?.elapsed().ok();
        if temporary && age(&file).is_some_and(|age| age > LEFT_OVER) {
            let _ = fs::remove_file(file.path());
        }
    }
}

#[cfg(unix)]
fn mode_of(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let file = fs::metadata(path).ok()?;
    // The user can always read the new file: that may be why the old one could not be read.
    Some(file.permissions().mode() & 0o777 | 0o600)
}

#[cfg(not(unix))]
fn mode_of(_: &Path) -> Option<u32> {
    None
}

#[cfg_attr(not(unix), expect(unused_variables))]
fn write(path: &Path, bytes: &[u8], mode: Option<u32>) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if let Some(mode) = mode {
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    }
    let mut file = options.open(path)?;
    // The umask takes bits away from `mode`, and a file that was there keeps its own.
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    file.write_all(bytes)?;
    flush(&file)
}

/// The bytes go to the disk before the rename does, or a power cut can leave an empty file
/// under the good name. A barrier is enough for that order and takes less than a
/// millisecond, where the full flush of `sync_all` takes about five.
#[cfg(target_os = "macos")]
fn flush(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let file = file.as_raw_fd();
    // A network volume may have no barrier. The full flush of `sync_all` it may not have
    // either, so what follows is the plain one.
    // SAFETY: the descriptor stays open while `file` is borrowed.
    let done = unsafe { libc::fcntl(file, libc::F_BARRIERFSYNC) != -1 || libc::fsync(file) != -1 };
    if done {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "macos"))]
fn flush(file: &File) -> io::Result<()> {
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// A fresh folder of the test's own.
    fn folder(name: &str) -> PathBuf {
        let folder =
            std::env::temp_dir().join(format!("rever-kept-file-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    fn names(folder: &Path) -> Vec<String> {
        let entries = fs::read_dir(folder).unwrap();
        let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<String> = names.collect();
        names.sort();
        names
    }

    #[test]
    fn a_missing_file_is_empty_and_an_unreadable_one_is_an_error() {
        let folder = folder("read");
        let file = folder.join("list.json");
        assert_eq!(read_json::<Vec<u32>>(&file).unwrap(), None);
        fs::write(&file, "[1,2]").unwrap();
        assert_eq!(read_json::<Vec<u32>>(&file).unwrap(), Some(vec![1, 2]));
        for broken in [&b"[1,2"[..], b"", b"{}", b"[\"\xff\"]"] {
            fs::write(&file, broken).unwrap();
            assert!(read_json::<Vec<u32>>(&file).is_err(), "{broken:?}");
        }
        fs::remove_file(&file).unwrap();
        // Something is there, whatever it is.
        fs::create_dir(&file).unwrap();
        assert!(read_json::<Vec<u32>>(&file).is_err());
    }

    #[test]
    fn files_set_aside_one_after_the_other_all_stay() {
        let folder = folder("aside");
        let file = folder.join("list.json");
        let asides: Vec<String> = (0..20)
            .map(|round| {
                fs::write(&file, round.to_string()).unwrap();
                set_aside(&file).unwrap().unwrap()
            })
            .collect();
        for (round, aside) in asides.iter().enumerate() {
            assert!(aside.starts_with("list.json.broken-"), "{aside}");
            let kept = fs::read_to_string(folder.join(aside)).unwrap();
            assert_eq!(kept, round.to_string());
        }
        assert_eq!(set_aside(&file).unwrap(), None);
        assert_eq!(names(&folder).len(), 20);
    }

    #[test]
    fn a_save_puts_a_whole_new_file_in_the_place_of_the_old_one() {
        let folder = folder("whole");
        let file = folder.join("new").join("list.json");
        save(&file, b"old", false).unwrap();
        let old = file.with_file_name("the old file");
        fs::hard_link(&file, &old).unwrap();
        assert_eq!(save(&file, b"new", false).unwrap(), None);
        assert_eq!(fs::read(&file).unwrap(), b"new");
        assert_eq!(fs::read(&old).unwrap(), b"old");
        assert_eq!(names(&folder.join("new")), ["list.json", "the old file"]);
    }

    #[test]
    fn a_save_over_an_unreadable_file_keeps_it_under_another_name() {
        let folder = folder("unreadable");
        let file = folder.join("list.json");
        // Somebody took it away in the meantime.
        assert_eq!(save(&file, b"[]", true).unwrap(), None);
        fs::write(&file, "[1,2").unwrap();
        let aside = save(&file, b"[3]", true).unwrap().unwrap();
        assert_eq!(names(&folder), ["list.json", &aside]);
        assert_eq!(fs::read(folder.join(aside)).unwrap(), b"[1,2");
        assert_eq!(fs::read(&file).unwrap(), b"[3]");
    }

    #[test]
    fn a_save_that_fails_is_an_error_and_leaves_nothing_behind() {
        let folder = folder("fails");
        // A folder with something in it cannot be replaced by a file.
        fs::create_dir_all(folder.join("list.json/inside")).unwrap();
        assert!(save(&folder.join("list.json"), b"x", false).is_err());
        assert_eq!(names(&folder), ["list.json"]);
        assert!(save(Path::new("/"), b"x", false).is_err());
    }

    #[test]
    fn saves_at_the_same_time_do_not_mix() {
        let folder = folder("together");
        let file = folder.join("list.json");
        std::thread::scope(|scope| {
            for writer in b'a'..=b'h' {
                let file = &file;
                scope.spawn(move || {
                    for size in 1..=30 {
                        save(file, &vec![writer; size * 5_000], false).unwrap();
                        let read = fs::read(file).unwrap();
                        assert!(!read.is_empty() && read.len().is_multiple_of(5_000));
                        assert!(read.iter().all(|byte| *byte == read[0]));
                    }
                });
            }
        });
        assert_eq!(names(&folder), ["list.json"]);
    }

    #[test]
    fn only_an_old_temporary_file_of_the_same_name_is_removed() {
        let folder = folder("left-over");
        let old = SystemTime::now() - Duration::from_secs(3_600);
        for name in ["list.json.tmp", "list.json.7-0.tmp", "other.json.7-0.tmp"] {
            let file = File::create(folder.join(name)).unwrap();
            file.set_modified(old).unwrap();
        }
        // Another save is still writing this one.
        fs::write(folder.join("list.json.8-0.tmp"), "half").unwrap();
        save(&folder.join("list.json"), b"x", false).unwrap();
        assert_eq!(
            names(&folder),
            ["list.json", "list.json.8-0.tmp", "other.json.7-0.tmp"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_file_keeps_its_rights_and_a_private_one_is_closed() {
        use std::os::unix::fs::PermissionsExt;
        let folder = folder("rights");
        let file = folder.join("list.json");
        let set = |mode| fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        let mode = || mode_of(&file).unwrap();
        fs::write(&file, "old").unwrap();
        for rights in [0o600, 0o644, 0o666] {
            set(rights);
            save(&file, b"new", false).unwrap();
            assert_eq!(mode(), rights);
        }
        save_private(&file, b"new", false).unwrap();
        assert_eq!(mode(), 0o600);
        let aside = save(&file, b"new", true).unwrap().unwrap();
        assert_eq!(mode_of(&folder.join(aside)), Some(0o600));
        assert_eq!(mode(), 0o600);
        set(0o000);
        assert!(save(&file, b"new", true).unwrap().is_some());
        assert_eq!(fs::read(&file).unwrap(), b"new");
        fs::remove_file(&file).unwrap();
        save_private(&file, b"new", false).unwrap();
        assert_eq!(mode(), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_or_a_file_behind_a_link_works() {
        use std::os::unix::fs::symlink;
        let folder = folder("link");
        let (real, link) = (folder.join("real"), folder.join("link"));
        fs::create_dir(&real).unwrap();
        symlink(&real, &link).unwrap();
        save(&link.join("list.json"), b"1", false).unwrap();
        assert!(save(&link.join("list.json"), b"2", true).unwrap().is_some());
        assert_eq!(fs::read(real.join("list.json")).unwrap(), b"2");
        assert_eq!(names(&real).len(), 2);

        let elsewhere = folder.join("elsewhere.json");
        fs::write(&elsewhere, "old").unwrap();
        symlink(&elsewhere, link.join("linked.json")).unwrap();
        save(&link.join("linked.json"), b"new", false).unwrap();
        assert!(real.join("linked.json").is_symlink());
        assert_eq!(fs::read(&elsewhere).unwrap(), b"new");
    }
}
