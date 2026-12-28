//! The loopback listener of the test sites.

use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// A loopback port that is open until this is dropped. The thread that waits for the next
/// connection would keep its listener for as long as the test program runs, and all tests
/// share one limit of open files, 256 on a Mac.
pub(crate) struct Listening {
    pub(crate) port: u16,
    over: Arc<AtomicBool>,
}

impl Listening {
    /// Hands each connection to `serve`, one after the other.
    pub(crate) fn new(mut serve: impl FnMut(TcpStream) + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let over = Arc::new(AtomicBool::new(false));
        let ends = over.clone();
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                if ends.load(Ordering::SeqCst) {
                    return;
                }
                serve(socket.expect("a connection to a test site"));
            }
        });
        Self { port, over }
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        self.over.store(true, Ordering::SeqCst);
        // The thread sees it when the next connection comes.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}
