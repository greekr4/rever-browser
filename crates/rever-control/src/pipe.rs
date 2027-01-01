//! The control connection on Windows: a named pipe in the place of the Unix socket.
//!
//! What stands between this pipe and everybody else:
//!
//! - Its access list has one entry, the user. It belongs to the user, and it takes no entries
//!   from elsewhere. Who comes over the network is turned away.
//! - Its name holds the id of this process and a number nobody can guess, so nobody can have
//!   made it before. Should the name exist all the same, nothing is served.
//! - The client reads the name in the endpoint file, which only the user can read, and asks
//!   Windows who serves the pipe before it says a word. Another process than the one in the
//!   name, or one of another user, gets no token. Neither may the server act in our name.
//! - Windows names the process of a client. What that may do follows from it, see
//!   [`crate::windows_process`]. The token is asked for as on Unix.

use std::ffi::OsStr;
use std::fs::File;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, ErrorKind, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use rever_core::windows_rights::{Rights, user};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_PIPE_CONNECTED_STATE, FILE_PIPE_LOCAL_INFORMATION, FilePipeLocalInformation,
    NtQueryInformationFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    WriteFile,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, IO_STATUS_BLOCK, OVERLAPPED,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};

use crate::agent::Process;
use crate::socket::{Access, ControlServer, Handler, TAKEN, serve_client};
use crate::windows_process::{Held, branch_of};

/// On this computer: a name with another one in it would lead to a stranger with our token.
const PREFIX: &str = r"\\.\pipe\rever-";
const BUFFER: u32 = 64 * 1024;
/// How long a client waits while the server makes room for it.
const BUSY: Duration = Duration::from_secs(5);

/// One end of a connection. Its clones are the same end, as with a Unix socket.
#[derive(Clone)]
pub(crate) struct PipeStream(Arc<End>);

struct End {
    pipe: OwnedHandle,
    /// In milliseconds, or [`INFINITE`].
    read_timeout: AtomicU32,
    write_timeout: AtomicU32,
}

impl PipeStream {
    fn new(pipe: OwnedHandle) -> Self {
        Self(Arc::new(End {
            pipe,
            read_timeout: INFINITE.into(),
            write_timeout: INFINITE.into(),
        }))
    }

    /// Opens the pipe `name`, when the process in its name serves it.
    pub(crate) fn connect(name: &str) -> io::Result<Self> {
        let server = name
            .strip_prefix(PREFIX)
            .and_then(|rest| rest.split_once('-'))
            .and_then(|(pid, _)| pid.parse::<u32>().ok())
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "not a pipe of Rever"))?;
        let name = wide(name);
        let until = Instant::now() + BUSY;
        let pipe = loop {
            // SAFETY: the name ends in a zero, and the handle is checked before it is owned.
            let pipe = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    null_mut(),
                )
            };
            match owned(pipe) {
                Err(error) if is(&error, ERROR_PIPE_BUSY) && Instant::now() < until => {
                    // SAFETY: the name ends in a zero.
                    unsafe { WaitNamedPipeW(name.as_ptr(), 100) };
                }
                pipe => break pipe?,
            }
        };
        if !is_served_by(&pipe, server)? {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "another program answers in the place of Rever",
            ));
        }
        Ok(Self::new(pipe))
    }

    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        Ok(self.clone())
    }

    pub(crate) fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.read_timeout.store(wait(timeout), Ordering::Relaxed);
        Ok(())
    }

    pub(crate) fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.write_timeout.store(wait(timeout), Ordering::Relaxed);
        Ok(())
    }

    /// Whether the other end is closed, also while there is something of it left to read.
    pub(crate) fn gone(&self) -> bool {
        let mut answered = IO_STATUS_BLOCK::default();
        let mut state = FILE_PIPE_LOCAL_INFORMATION::default();
        // SAFETY: the call writes into two values of ours that are as long as it says.
        let status = unsafe {
            NtQueryInformationFile(
                self.0.pipe.as_raw_handle(),
                &mut answered,
                (&raw mut state).cast(),
                size_of_val(&state) as u32,
                FilePipeLocalInformation,
            )
        };
        status < 0 || state.NamedPipeState != FILE_PIPE_CONNECTED_STATE
    }

    /// Runs one call that Windows may finish later, and waits for its end.
    fn run(&self, timeout: u32, start: impl FnOnce(*mut OVERLAPPED) -> i32) -> io::Result<usize> {
        let pipe = self.0.pipe.as_raw_handle();
        let mut call = Overlapped::new()?;
        let mut late = false;
        if let Err(error) = succeeded(start(&mut call.0)) {
            if !is(&error, ERROR_IO_PENDING) {
                return Err(error);
            }
            late = !call.ended(timeout);
            if late {
                // SAFETY: the pipe is open, and the call is one on it.
                unsafe { CancelIoEx(pipe, &call.0) };
            }
        }
        let mut bytes = 0;
        // SAFETY: as above. It waits for a call that was cancelled too, for until that has ended
        // Windows writes into its buffer.
        match succeeded(unsafe { GetOverlappedResult(pipe, &call.0, &mut bytes, 1) }) {
            Err(error) if late && is(&error, ERROR_OPERATION_ABORTED) => {
                Err(ErrorKind::TimedOut.into())
            }
            Err(error) => Err(error),
            Ok(()) => Ok(bytes as usize),
        }
    }
}

impl Read for &PipeStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let timeout = self.0.read_timeout.load(Ordering::Relaxed);
        let length = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        let read = self.run(timeout, |call| {
            let pipe = self.0.pipe.as_raw_handle();
            // SAFETY: `run` returns after the call has ended, so the buffer outlives it.
            unsafe { ReadFile(pipe, buffer.as_mut_ptr(), length, null_mut(), call) }
        });
        match read {
            Err(error) if is(&error, ERROR_BROKEN_PIPE) => Ok(0),
            read => read,
        }
    }
}

impl Write for &PipeStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let timeout = self.0.write_timeout.load(Ordering::Relaxed);
        let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        self.run(timeout, |call| {
            let pipe = self.0.pipe.as_raw_handle();
            // SAFETY: as in `read`.
            unsafe { WriteFile(pipe, bytes.as_ptr(), length, null_mut(), call) }
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for PipeStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buffer)
    }
}

impl Write for PipeStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        (&*self).write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A call that Windows may finish later, with the event that says so.
struct Overlapped(
    OVERLAPPED,
    #[expect(dead_code, reason = "closes the event")] OwnedHandle,
);

impl Overlapped {
    fn new() -> io::Result<Self> {
        // SAFETY: an event without a name, and a null handle is an error.
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        succeeded(i32::from(!event.is_null()))?;
        let call = OVERLAPPED {
            hEvent: event,
            ..OVERLAPPED::default()
        };
        // SAFETY: nobody else has the event.
        Ok(Self(call, unsafe { OwnedHandle::from_raw_handle(event) }))
    }

    fn ended(&self, timeout: u32) -> bool {
        // SAFETY: the event is open as long as `self`.
        unsafe { WaitForSingleObject(self.0.hEvent, timeout) == WAIT_OBJECT_0 }
    }
}

/// Serves under one name. Somebody is always there for the next client, so that the name never
/// is free while this lives.
struct Listener {
    name: Vec<u16>,
    rights: Rights,
    next: OwnedHandle,
}

impl Listener {
    fn new(name: &str) -> io::Result<Self> {
        let user = user()?;
        let rights = Rights::read(&format!("O:{user}D:P(A;;FA;;;{user})"))?;
        let name = wide(name);
        // It fails on a name that is there, whoever has it.
        let next = instance(&name, &rights, FILE_FLAG_FIRST_PIPE_INSTANCE)?;
        Ok(Self { name, rights, next })
    }

    /// The next client, or `None` once `stop` is set.
    fn accept(&mut self, stop: &AtomicBool) -> io::Result<Option<PipeStream>> {
        let mut call = Overlapped::new()?;
        let pipe = self.next.as_raw_handle();
        // SAFETY: the pipe is open, and below the call is waited for before it goes.
        let asked = succeeded(unsafe { ConnectNamedPipe(pipe, &mut call.0) });
        match asked {
            Err(error) if is(&error, ERROR_IO_PENDING) => {
                while !call.ended(50) {
                    if stop.load(Ordering::Relaxed) {
                        // SAFETY: the pipe is open, and the call is one on it.
                        unsafe {
                            CancelIoEx(pipe, &call.0);
                            GetOverlappedResult(pipe, &call.0, &mut 0, 1);
                        }
                        return Ok(None);
                    }
                }
            }
            // It came before it was asked for, and with the second it has left again.
            Err(error) if is(&error, ERROR_PIPE_CONNECTED) || is(&error, ERROR_NO_DATA) => {}
            asked => asked?,
        }
        let next = instance(&self.name, &self.rights, 0)?;
        Ok(Some(PipeStream::new(std::mem::replace(
            &mut self.next,
            next,
        ))))
    }
}

fn instance(name: &[u16], rights: &Rights, first: u32) -> io::Result<OwnedHandle> {
    // SAFETY: the name ends in a zero, and `rights` outlives the call.
    owned(unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            BUFFER,
            BUFFER,
            0,
            &rights.attributes(),
        )
    })
}

/// Whether the process `server` serves `pipe`, and is one of this user.
fn is_served_by(pipe: &OwnedHandle, server: u32) -> io::Result<bool> {
    let mut serves = 0;
    // SAFETY: the pipe is open, and the answer goes into a number of ours.
    succeeded(unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut serves) })?;
    let ours = || Held::open(serves).is_some_and(|process| process.is_of_this_user());
    Ok(serves == server && ours())
}

/// The process of the app's own that the client of `stream` is or runs under, when `root` is the
/// app. Asked once, as the client connects. Whoever has left by then is nobody.
fn caller(stream: &PipeStream, root: Option<u32>) -> Option<Process> {
    let mut pid = 0;
    // SAFETY: the pipe is open, and the answer goes into a number of ours.
    let named = unsafe { GetNamedPipeClientProcessId(stream.0.pipe.as_raw_handle(), &mut pid) };
    let branch = branch_of(pid, root?)?;
    (named != 0 && !stream.gone()).then_some(branch)
}

/// Serves calls on a pipe of its own, whose name [`ControlServer::path`] says. The file `path`
/// stands for the data folder: as long as this serves, nobody else does, and it goes with the
/// process, however that ends.
pub fn serve(
    path: &Path,
    token: &str,
    trusted_root: Option<u32>,
    handler: Handler,
) -> Result<ControlServer, String> {
    let held = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(path)
        .map_err(|error| match is(&error, ERROR_SHARING_VIOLATION) {
            true => format!("{TAKEN} {}", path.display()),
            false => format!("failed to hold {path:?}: {error}"),
        })?;
    // Only so that nobody makes it before us. Who is there can read it in the list of all pipes.
    let number = RandomState::new().build_hasher().finish();
    let name = format!("{PREFIX}{}-{number:016x}", std::process::id());
    let mut listener =
        Listener::new(&name).map_err(|error| format!("failed to serve {name}: {error}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let token: Arc<str> = token.into();
    let thread_stop = stop.clone();
    let thread = std::thread::Builder::new()
        .name("rever-control".to_owned())
        .spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                let stream = match listener.accept(&thread_stop) {
                    Ok(Some(stream)) => stream,
                    Ok(None) => break,
                    // Windows has no room for a pipe: it may have some later.
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                };
                let (token, handler) = (token.clone(), handler.clone());
                // One thread per client, as on Unix.
                let _ = std::thread::Builder::new()
                    .name("rever-control-client".to_owned())
                    .spawn(move || {
                        let (access, own) = match caller(&stream, trusted_root) {
                            Some(child) => {
                                let own = format!("pid:{}:{}", child.pid, child.started);
                                (Access::Full, Some(own))
                            }
                            None => (Access::ReadOnly, None),
                        };
                        serve_client(stream, &token, access, own.as_deref(), &handler);
                    });
            }
        })
        .map_err(|error| format!("failed to start the thread of the pipe: {error}"))?;
    Ok(ControlServer::new(PathBuf::from(name), stop, thread, held))
}

fn wide(text: &str) -> Vec<u16> {
    OsStr::new(text).encode_wide().chain([0]).collect()
}

fn wait(timeout: Option<Duration>) -> u32 {
    timeout.map_or(INFINITE, |timeout| {
        u32::try_from(timeout.as_millis()).unwrap_or(INFINITE)
    })
}

fn is(error: &io::Error, code: u32) -> bool {
    error.raw_os_error() == Some(code as i32)
}

fn succeeded(answer: i32) -> io::Result<()> {
    if answer == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A handle that was just made, or why it was not.
fn owned(handle: *mut std::ffi::c_void) -> io::Result<OwnedHandle> {
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle is a new one, and nobody else has it.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

#[cfg(test)]
impl PipeStream {
    /// Two ends of one connection, as `UnixStream::pair` makes them.
    pub(crate) fn pair() -> io::Result<(Self, Self)> {
        let number = RandomState::new().build_hasher().finish();
        let name = format!("{PREFIX}{}-{number:016x}", std::process::id());
        let mut listener = Listener::new(&name)?;
        let client = Self::connect(&name)?;
        let server = listener.accept(&AtomicBool::new(false))?;
        Ok((client, server.ok_or(ErrorKind::NotConnected)?))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};

    use serde_json::{Value, json};
    use windows_sys::Win32::Foundation::{ERROR_BAD_IMPERSONATION_LEVEL, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, RevertToSelf,
    };
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;

    use rever_core::windows_jobs::Job;

    use super::*;
    use crate::client::ControlClient;
    use crate::socket::{Call, Client, Reply};

    /// What the caller below connects to.
    const CALL: &str = "REVER_TEST_CALL";
    /// Set when it waits until whoever started it has ended.
    const LATER: &str = "REVER_TEST_CALL_LATER";

    /// No test of its own: some tests run it as another process.
    #[test]
    fn calls_when_told() {
        let Ok(name) = std::env::var(CALL) else {
            return;
        };
        if std::env::var_os(LATER).is_some() {
            std::thread::sleep(Duration::from_secs(1));
        }
        let mut stream = PipeStream::connect(&name).unwrap();
        let line = r#"{"token":"t0ken","tool":"browser_click","agent":"pid:42:7"}"#;
        writeln!(stream, "{line}").unwrap();
        let mut reply = String::new();
        BufReader::new(stream).read_line(&mut reply).unwrap();
        println!("{reply}");
    }

    fn caller_of(name: &str) -> Child {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "pipe::tests::calls_when_told", "--nocapture"]);
        command.env(CALL, name).stdout(Stdio::piped());
        command.spawn().unwrap()
    }

    /// A process of this user that has nothing to do with the pipe.
    fn stranger() -> Child {
        let mut command = Command::new("ping");
        command
            .args(["-n", "60", "127.0.0.1"])
            .stdout(Stdio::null());
        command.spawn().unwrap()
    }

    fn end(mut child: Child) {
        child.kill().unwrap();
        child.wait().unwrap();
    }

    fn name(pid: u32, label: &str) -> String {
        format!("{PREFIX}{pid}-{label}-{}", std::process::id())
    }

    fn me() -> u32 {
        std::process::id()
    }

    fn start(label: &str, root: Option<u32>) -> ControlServer {
        let file = std::env::temp_dir().join(format!("rever-pipe-{label}-{}", me()));
        let handler: Handler = Arc::new(|call: Call, access: Access, _: &Client| {
            let full = access == Access::Full;
            Reply::result(json!({ "full": full, "agent": call.agent }))
        });
        serve(&file, "t0ken", root, handler).unwrap()
    }

    #[test]
    fn a_name_that_somebody_else_has_is_not_served() {
        let name = name(me(), "squatted");
        // It lets everybody in, as one would who waits for us.
        let rights = Rights::read("D:(A;;FA;;;WD)").unwrap();
        let squatter = instance(&wide(&name), &rights, 0).unwrap();
        assert!(Listener::new(&name).is_err());
        drop(squatter);
        assert!(Listener::new(&name).is_ok());
    }

    #[test]
    fn a_server_that_is_not_the_one_in_the_name_gets_no_token() {
        let rever = stranger();
        let name = name(rever.id(), "instead");
        let mut listener = Listener::new(&name).unwrap();
        let error = ControlClient::connect(&name, "t0ken").err().unwrap();
        assert!(error.contains("in the place of Rever"), "{error}");
        end(rever);
        // It came and left, and said nothing.
        let mut stream = listener.accept(&AtomicBool::new(false)).unwrap().unwrap();
        assert_eq!(stream.read(&mut [0; 8]).unwrap(), 0);
    }

    #[test]
    fn a_server_of_another_user_is_not_rever() {
        let (client, _server) = PipeStream::pair().unwrap();
        assert!(is_served_by(&client.0.pipe, me()).unwrap());
        // A service of Windows that talks to every user of the computer.
        let service = File::options()
            .read(true)
            .write(true)
            .open(r"\\.\pipe\srvsvc");
        let service = OwnedHandle::from(service.unwrap());
        let mut pid = 0;
        // SAFETY: the pipe is open, and the answer goes into a number of ours.
        succeeded(unsafe { GetNamedPipeServerProcessId(service.as_raw_handle(), &mut pid) })
            .unwrap();
        assert!(!is_served_by(&service, pid).unwrap());
    }

    #[test]
    fn a_server_may_not_act_in_the_name_of_its_client() {
        let (mut client, mut server) = PipeStream::pair().unwrap();
        client.write_all(b"x").unwrap();
        server.read_exact(&mut [0]).unwrap();
        let program = std::env::current_exe().unwrap();
        // SAFETY: the pipe is open, and this thread is itself again before anything can fail.
        let opened = unsafe {
            succeeded(ImpersonateNamedPipeClient(server.0.pipe.as_raw_handle())).unwrap();
            let opened = File::open(program);
            succeeded(RevertToSelf()).unwrap();
            opened
        };
        assert!(is(&opened.unwrap_err(), ERROR_BAD_IMPERSONATION_LEVEL));
    }

    #[test]
    fn a_name_that_leads_elsewhere_is_not_opened() {
        for name in [
            r"\\server\pipe\rever-1-a",
            r"\\.\pipe\other-1-a",
            r"\\.\pipe\rever-a-1",
            "control.sock",
        ] {
            let error = PipeStream::connect(name).err().unwrap();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{name}");
        }
    }

    /// The owner and the access list of `descriptor`, as Windows writes them.
    fn sddl(descriptor: PSECURITY_DESCRIPTOR) -> String {
        let (mut text, mut length) = (null_mut(), 0);
        // SAFETY: the text is as long as the call says, and is freed after it was copied.
        unsafe {
            succeeded(ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut text,
                &mut length,
            ))
            .unwrap();
            let said = std::slice::from_raw_parts(text, length as usize);
            let said = String::from_utf16_lossy(said);
            LocalFree(text.cast());
            said.trim_end_matches('\0').to_owned()
        }
    }

    #[test]
    fn the_user_alone_is_on_the_access_list() {
        let mut listener = Listener::new(&name(me(), "rights")).unwrap();
        let user = user().unwrap();
        let wanted = Rights::read(&format!("O:{user}D:P(A;;FA;;;{user})")).unwrap();
        let wanted = sddl(wanted.attributes().lpSecurityDescriptor);
        let listed = |pipe: &OwnedHandle| {
            let mut descriptor = null_mut();
            // SAFETY: the pipe is open, and the descriptor is freed after it was read.
            unsafe {
                let error = GetSecurityInfo(
                    pipe.as_raw_handle(),
                    SE_KERNEL_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    &mut descriptor,
                );
                assert_eq!(error, 0);
                let listed = sddl(descriptor);
                LocalFree(descriptor);
                listed
            }
        };
        assert_eq!(listed(&listener.next), wanted);
        // The same for who is next in the line.
        let client = PipeStream::connect(&name(me(), "rights")).unwrap();
        listener.accept(&AtomicBool::new(false)).unwrap().unwrap();
        assert_eq!(listed(&listener.next), wanted);
        drop(client);
    }

    #[test]
    fn nobody_comes_in_over_the_network() {
        let server = start("network", None);
        let here = server.path().to_str().unwrap();
        let there = here.replacen(r"\\.\", r"\\localhost\", 1);
        let open = |name: &str| File::options().read(true).write(true).open(name);
        assert!(open(here).is_ok());
        let error = open(&there).unwrap_err();
        println!("over the network: {error}");
    }

    #[test]
    fn a_child_of_the_app_is_named_by_windows_and_not_by_itself() {
        let server = start("child", Some(me()));
        let child = caller_of(server.path().to_str().unwrap());
        let started = Held::open(child.id()).unwrap().started;
        let id = child.id();
        let said = child.wait_with_output().unwrap().stdout;
        let said = String::from_utf8(said).unwrap();
        let reply = said
            .lines()
            .find_map(|line| line.find('{').map(|at| &line[at..]));
        let reply: Value = serde_json::from_str(reply.unwrap()).unwrap();
        let agent = format!("pid:{id}:{started}");
        assert_eq!(reply["result"], json!({ "full": true, "agent": agent }));
    }

    /// An agent that stays, and a shell of it that starts a caller and ends before it calls.
    #[test]
    fn a_caller_whose_shell_has_ended_is_still_of_the_agent_it_came_from() {
        let server = start("orphan", Some(me()));
        let script = std::env::temp_dir().join(format!("rever-orphan-{}.cmd", me()));
        let call = format!(
            "\"{}\" --exact pipe::tests::calls_when_told --nocapture",
            std::env::current_exe().unwrap().display()
        );
        let lines = format!("@cmd /c start \"\" /b {call}\r\n@ping -n 60 127.0.0.1 >nul\r\n");
        std::fs::write(&script, lines).unwrap();
        // Of an agent in a job, and of a program that is in none.
        for in_job in [true, false] {
            let job = Job::new().unwrap();
            let mut command = Command::new(&script);
            command.env(CALL, server.path()).env(LATER, "1");
            let mut agent = command.stdout(Stdio::piped()).spawn().unwrap();
            if in_job {
                job.take_in(&agent);
            }
            let id = agent.id();
            let started = Held::open(id).unwrap().started;
            let mut said = BufReader::new(agent.stdout.take().unwrap()).lines();
            let reply = said.find_map(|line| {
                let line = line.unwrap();
                line.find('{').map(|at| line[at..].to_owned())
            });
            drop(job);
            end(agent);
            let reply: Value = serde_json::from_str(&reply.unwrap()).unwrap();
            let own = format!("pid:{id}:{started}");
            let agent = if in_job { own.as_str() } else { "pid:42:7" };
            assert_eq!(reply["result"], json!({ "full": in_job, "agent": agent }));
        }
        std::fs::remove_file(script).unwrap();
    }

    #[test]
    fn a_caller_outside_the_family_may_only_read() {
        let app = stranger();
        for (label, root) in [("outside", Some(app.id())), ("nobody", None)] {
            let server = start(label, root);
            let mut client =
                ControlClient::connect(server.path().to_str().unwrap(), "t0ken").unwrap();
            let reply = client.request("browser_click", json!({})).unwrap();
            assert_eq!(reply["full"], false, "{label}");
        }
        end(app);
    }

    #[test]
    fn a_caller_that_has_left_is_nobody() {
        // This process itself: it runs, and it is of the family.
        let (client, server) = PipeStream::pair().unwrap();
        assert_eq!(caller(&server, Some(me())).map(|one| one.pid), Some(me()));
        drop(client);
        assert_eq!(caller(&server, Some(me())), None);
        // A child that ended. `child` keeps its id from being given out again.
        let name = name(me(), "left");
        let mut listener = Listener::new(&name).unwrap();
        let mut child = caller_of(&name);
        let server = listener.accept(&AtomicBool::new(false)).unwrap().unwrap();
        assert_eq!(
            caller(&server, Some(me())).map(|one| one.pid),
            Some(child.id())
        );
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(caller(&server, Some(me())), None);
    }

    #[test]
    fn many_callers_at_once_all_get_an_answer() {
        let server = start("many", Some(me()));
        let name = server.path().to_str().unwrap();
        std::thread::scope(|scope| {
            for _ in 0..40 {
                scope.spawn(|| {
                    let mut client = ControlClient::connect(name, "t0ken").unwrap();
                    let reply = client.request("browser_tabs", json!({})).unwrap();
                    assert_eq!(reply["full"], true);
                });
            }
        });
    }

    #[test]
    fn a_server_that_closed_is_gone() {
        let server = start("closed", None);
        let name = server.path().to_str().unwrap().to_owned();
        server.close();
        assert!(ControlClient::connect(&name, "t0ken").is_err());
    }
}
