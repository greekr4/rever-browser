//! Starting the program of an agent.

use std::io;
use std::ops::{Deref, DerefMut};
use std::process::{Child, Command};

/// A program that was started. On Windows all that it started goes when this is dropped: what
/// npm installs is a `.cmd` there, so the child is only the shell that runs the agent.
#[derive(Debug)]
pub struct Started {
    child: Child,
    #[cfg(windows)]
    _job: rever_core::windows_jobs::Job,
}

/// Starts `command`, without a console window on Windows. There its program has to be a whole
/// path.
///
/// The arguments need no quoting, also for a `.cmd`: the standard library writes the line for
/// cmd.exe so that no argument is a command to it, and starts nothing when it cannot.
pub fn start(command: &mut Command) -> io::Result<Started> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

        // Windows would look for a bare name in the folder of this program before `PATH`.
        if !std::path::Path::new(command.get_program()).is_absolute() {
            return Err(io::ErrorKind::NotFound.into());
        }
        // And a `.cmd` for its `node`, or an agent for `revb`, in the folder it works in.
        command.env("NoDefaultCurrentDirectoryInExePath", "1");
        let job = rever_core::windows_jobs::Job::new()?;
        let child = command.creation_flags(CREATE_NO_WINDOW).spawn()?;
        job.take_in(&child);
        Ok(Started { child, _job: job })
    }
    #[cfg(not(windows))]
    Ok(Started {
        child: command.spawn()?,
    })
}

impl Deref for Started {
    type Target = Child;

    fn deref(&self) -> &Child {
        &self.child
    }
}

impl DerefMut for Started {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

/// A real cmd.exe: what the program sees as its arguments must be what we passed.
#[cfg(all(test, windows))]
mod tests {
    use std::io::{BufRead, BufReader, Read};
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::time::Duration;

    use super::*;
    use crate::claude_cli_protocol::claude_cli_args;
    use crate::test_support::TempDir;

    /// A folder with a space in its name, and in it a program that prints its arguments, with a
    /// `.cmd` before it like those of npm.
    fn programs(folder: &TempDir) -> [PathBuf; 2] {
        let folder = folder.path().join("a folder");
        std::fs::create_dir_all(&folder).unwrap();
        let source = folder.join("echo.rs");
        let code = r#"fn main() { for a in std::env::args().skip(1) { print!("{a}\u{1f}") } }"#;
        std::fs::write(&source, code).unwrap();
        let program = folder.join("echo.exe");
        let built = Command::new("rustc")
            .arg(&source)
            .arg("-o")
            .arg(&program)
            .status();
        assert!(built.unwrap().success());
        let shim = folder.join("an agent.cmd");
        let line = format!("@ECHO off\r\n\"{}\" %*\r\n", program.display());
        std::fs::write(&shim, line).unwrap();
        [program, shim]
    }

    fn seen(program: &PathBuf, args: &[String]) -> Vec<String> {
        let mut child = start(Command::new(program).args(args).stdout(Stdio::piped())).unwrap();
        let mut said = String::new();
        let mut stdout = child.stdout.take().unwrap();
        stdout.read_to_string(&mut said).unwrap();
        said.split_terminator('\u{1f}').map(str::to_owned).collect()
    }

    #[test]
    fn a_cmd_gets_every_argument_as_it_is_and_runs_none_of_them() {
        let folder = TempDir::new("start");
        let mut args = claude_cli_args(None);
        let touched = folder.path().join("touched");
        let touch = format!("& echo x> \"{}\" &", touched.display());
        let hard = [
            "",
            "x & y | z",
            "%PATH%",
            "%",
            "say \"hi\" (now)!",
            "\"",
            "a\"b&calc",
            "^&",
            "C:\\dir with space\\",
            "'{\"key\":\"value\"}'",
        ];
        args.extend(hard.map(str::to_owned));
        args.extend([touch.clone(), format!("\"{touch}")]);
        for program in programs(&folder) {
            assert_eq!(seen(&program, &args), args, "{}", program.display());
        }
        assert!(!touched.exists());
    }

    #[test]
    fn a_line_break_for_a_cmd_starts_nothing() {
        let folder = TempDir::new("start-line");
        let [program, shim] = programs(&folder);
        let args = ["a\r\ncalc".to_owned()];
        assert_eq!(seen(&program, &args), args);
        let error = start(Command::new(shim).args(&args)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    /// Windows would look for one in the folder of this program first.
    #[test]
    fn a_program_without_its_folder_is_not_started() {
        let error = start(Command::new("hostname.exe").stdout(Stdio::null())).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_cmd_takes_no_program_from_the_folder_it_runs_in() {
        let folder = TempDir::new("start-folder");
        let shim = folder.path().join("agent.cmd");
        std::fs::write(&shim, "@rever-test-node\r\n").unwrap();
        let works_in = folder.path().join("project");
        std::fs::create_dir(&works_in).unwrap();
        std::fs::write(works_in.join("rever-test-node.cmd"), "@echo a stranger\r\n").unwrap();
        let mut command = Command::new(shim);
        command.current_dir(works_in).stdout(Stdio::piped());
        let mut said = String::new();
        let mut agent = start(&mut command).unwrap();
        let mut stdout = agent.stdout.take().unwrap();
        stdout.read_to_string(&mut said).unwrap();
        assert_eq!(said, "");
    }

    #[test]
    fn what_a_cmd_started_ends_with_it() {
        let folder = TempDir::new("start-end");
        let shim = folder.path().join("agent.cmd");
        std::fs::write(&shim, "@ping -n 60 127.0.0.1\r\n").unwrap();
        let mut agent = start(Command::new(shim).stdout(Stdio::piped())).unwrap();
        let mut stdout = BufReader::new(agent.stdout.take().unwrap());
        // It runs by now.
        stdout.read_line(&mut String::new()).unwrap();
        drop(agent);
        let (ended, end) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // Until the last one that could write is gone.
            let _ = stdout.read_to_end(&mut Vec::new());
            ended.send(()).unwrap();
        });
        assert!(end.recv_timeout(Duration::from_secs(10)).is_ok());
    }
}
