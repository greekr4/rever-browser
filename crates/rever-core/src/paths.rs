//! Shared by the app and revb: where the app keeps its data, computed
//! the way Electron's `app.getPath('userData')` does, so both apps share one folder.
//! And what a name or a path from outside may be, which is less on Windows.

use std::borrow::Cow;
use std::io;
use std::path::{Path, PathBuf};

const APP_DIR: &str = "rever-browser";

/// Held by the app as long as it runs on a data folder, so every folder it used has one.
pub const INSTANCE_LOCK: &str = "rever-instance.lock";

/// Held by revb while it starts the app, so a folder it made holds this one alone.
pub const LAUNCH_LOCK: &str = "revb-launch.lock";

/// `env` looks up an environment variable; `os` is `std::env::consts::OS`.
pub fn user_data_dir(env: impl Fn(&str) -> Option<String>, os: &str, home: &str) -> PathBuf {
    let set = |name: &str| env(name).filter(|value| !value.is_empty());
    if let Some(dir) = set("REVER_USER_DATA_DIR") {
        return PathBuf::from(dir);
    }
    let app_data = match os {
        "macos" => PathBuf::from(home)
            .join("Library")
            .join("Application Support"),
        // Not the roaming one: a company's network would copy the logins to its server.
        "windows" => set("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(home).join("AppData").join("Local")),
        _ => set("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(home).join(".config")),
    };
    app_data.join(APP_DIR)
}

/// `name` as the name of a file, where it came from a site or holds a host. Call it last: on
/// Windows a name can be a place on another drive, a device or a part of another file.
pub fn file_name(name: &str) -> Cow<'_, str> {
    if cfg!(windows) {
        windows_name(name).into()
    } else {
        name.into()
    }
}

fn windows_name(name: &str) -> String {
    let taken = |c: char| c.is_control() || r#"<>:"/\|?*"#.contains(c);
    let name = name.replace(taken, "_");
    // Windows leaves these out, and then the file has another name than we say.
    let name = name.trim_end_matches(['.', ' ']);
    let stem = name.split('.').next().unwrap_or_default().trim_end();
    let stem = stem.to_ascii_uppercase();
    let port = ["COM", "LPT"]
        .iter()
        .find_map(|port| stem.strip_prefix(port));
    let is_port = port.is_some_and(|number| {
        let digit = |c: char| c.is_ascii_digit() || "\u{b9}\u{b2}\u{b3}".contains(c);
        number.chars().count() == 1 && number.contains(digit)
    });
    let devices = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
    if name.is_empty() || devices.contains(&stem.as_str()) || is_port {
        return format!("_{name}");
    }
    name.to_owned()
}

/// Whether `path` is on a drive of this computer: `C:\a`, and neither `\\host\a` nor one of the
/// other spellings that lead there. To look at a file of another computer is to sign in to it.
/// Only Windows has such paths.
#[cfg(windows)]
pub fn is_on_a_drive(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return false;
    };
    matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
}

#[cfg(not(windows))]
pub fn is_on_a_drive(_path: &Path) -> bool {
    true
}

/// What to start for the program `name`. Windows itself would look in the folder of this program
/// before it looks in `PATH`, so there it is the whole path.
pub fn program(name: &str) -> io::Result<PathBuf> {
    if !cfg!(windows) {
        return Ok(name.into());
    }
    let file = format!("{name}.exe");
    let path = std::env::var_os("PATH").unwrap_or_default();
    // An entry without a drive would be a place in the folder this program runs in.
    std::env::split_paths(&path)
        .filter(|folder| folder.is_absolute())
        .map(|folder| folder.join(&file))
        .find(|program| program.is_file())
        .ok_or_else(|| io::ErrorKind::NotFound.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_for_windows_is_one_file_of_the_folder_it_is_joined_to() {
        for (name, saved) in [
            ("report 1.pdf", "report 1.pdf"),
            ("C:tool.cmd", "C_tool.cmd"),
            (r"a\b/c", "a_b_c"),
            ("a\u{1}b", "a_b"),
            ("apiscan-[::1]-1.html", "apiscan-[__1]-1.html"),
            ("a. . ", "a"),
            ("...", "_"),
            ("PRN", "_PRN"),
            ("conout$.txt", "_conout$.txt"),
            ("Com\u{b9}.txt", "_Com\u{b9}.txt"),
            ("lpt9 .a.b", "_lpt9 .a.b"),
            ("com10.txt", "com10.txt"),
            ("\u{d55c}\u{ae00}.pdf", "\u{d55c}\u{ae00}.pdf"),
        ] {
            assert_eq!(windows_name(name), saved, "{name}");
            assert_eq!(windows_name(saved), saved, "{name}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_path_to_another_computer_is_not_one_on_a_drive() {
        for (path, drive) in [
            (r"C:\Users\me\a.txt", true),
            ("C:/Users/me/a.txt", true),
            (r"\\?\C:\Users\me\a.txt", true),
            (r"\\host\share\a.txt", false),
            ("//host/share/a.txt", false),
            (r"\\?\UNC\host\share\a.txt", false),
            (r"\\.\pipe\a", false),
            (r"\a.txt", false),
        ] {
            assert_eq!(is_on_a_drive(Path::new(path)), drive, "{path}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_program_is_one_of_path_or_none() {
        let found = program("cmd").unwrap();
        assert!(found.is_absolute() && found.is_file(), "{found:?}");
        assert!(program("rever-no-such-program").is_err());
    }

    #[test]
    fn uses_env_var_path_when_set() {
        let env = |name: &str| (name == "REVER_USER_DATA_DIR").then(|| "/tmp/e2e".to_owned());
        assert_eq!(user_data_dir(env, "macos", "/h"), PathBuf::from("/tmp/e2e"));
    }

    #[test]
    fn uses_default_location_per_os() {
        let none = |_: &str| None;
        assert_eq!(
            user_data_dir(none, "macos", "/h"),
            PathBuf::from("/h/Library/Application Support/rever-browser")
        );
        assert_eq!(
            user_data_dir(none, "linux", "/h"),
            PathBuf::from("/h/.config/rever-browser")
        );
        let appdata = |name: &str| (name == "LOCALAPPDATA").then(|| "/ad".to_owned());
        assert_eq!(
            user_data_dir(appdata, "windows", "/h"),
            PathBuf::from("/ad/rever-browser")
        );
    }
}
