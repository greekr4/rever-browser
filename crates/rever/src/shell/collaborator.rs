//! Collaborator (local only): a tiny HTTP listener on `127.0.0.1:<port>` for
//! out-of-band / blind detection. Plant the shown URL in a payload (SSRF, blind
//! XXE, a webhook field, a log sink); when the target reaches back to this
//! machine, the hit shows up here with its time, method, path and source addr.
//!
//! This catches callbacks ONLY from targets that can reach this machine
//! (loopback / lab), which is exactly rever's loopback+lab fence — public
//! internet callbacks are NOT supported (no external hosting).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gpui::{Context, Entity, MouseButton, MouseDownEvent, div, prelude::*, px};
use rever_ui_kit::text_input::TextInput;
use rever_ui_kit::theme::Theme;

use crate::app::Browser;

/// One inbound request recorded by the listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Hit {
    pub ts_ms: u64,
    pub method: String,
    pub path: String,
    pub source: String,
}

/// The open Collaborator: the port field plus the running listener.
pub(crate) struct Collaborator {
    pub port: Entity<TextInput>,
    pub inner: Listener,
}

impl Collaborator {
    pub(crate) fn new(port: Entity<TextInput>) -> Self {
        Collaborator {
            port,
            inner: Listener::new(mint_token()),
        }
    }
    pub(crate) fn token(&self) -> &str {
        &self.inner.token
    }
    pub(crate) fn listening(&self) -> bool {
        self.inner.listening()
    }
    pub(crate) fn bound_addr(&self) -> Option<&str> {
        self.inner.bound_addr()
    }
    pub(crate) fn hits(&self) -> Vec<Hit> {
        self.inner.hits()
    }
    pub(crate) fn error(&self) -> Option<String> {
        self.inner.error.clone()
    }
    pub(crate) fn start(&mut self, port: u16) {
        self.inner.start(port);
    }
    pub(crate) fn stop(&mut self) {
        self.inner.stop();
    }

    /// Fill in a bound address and a few hits for the `--ui-shot` preview, with no
    /// real listener. Shots run offscreen where nothing can call back.
    pub(crate) fn seed_for_shot(&mut self, addr: &str, hits: Vec<Hit>) {
        self.inner.bound = Some(addr.to_owned());
        *self
            .inner
            .hits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hits;
    }
}

/// The testable listener guts, free of any UI handle.
pub(crate) struct Listener {
    /// The unique token planted in payloads and matched on the path.
    pub token: String,
    hits: Arc<Mutex<Vec<Hit>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// The address the listener bound to, while it runs.
    bound: Option<String>,
    /// A listener error (e.g. the port was taken), for the UI.
    pub error: Option<String>,
}

/// Parse an HTTP request line ("GET /path HTTP/1.1") into method and path.
pub(crate) fn parse_request_line(line: &str) -> Option<(String, String)> {
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    if method.is_empty() || path.is_empty() {
        return None;
    }
    Some((method.to_uppercase(), path.to_owned()))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A short unique token for this session, from the clock — unique enough for a
/// local OOB marker (not a secret).
fn mint_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("rvr{:x}", nanos as u64 & 0xffff_ffff_ffff)
}

impl Listener {
    pub(crate) fn new(token: String) -> Self {
        Listener {
            token,
            hits: Arc::new(Mutex::new(Vec::new())),
            stop: Arc::new(AtomicBool::new(false)),
            thread: None,
            bound: None,
            error: None,
        }
    }

    pub(crate) fn listening(&self) -> bool {
        self.bound.is_some()
    }

    pub(crate) fn bound_addr(&self) -> Option<&str> {
        self.bound.as_deref()
    }

    pub(crate) fn hits(&self) -> Vec<Hit> {
        self.hits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Bind `127.0.0.1:port` and start accepting. A non-blocking accept loop lets
    /// `stop` end the thread without a self-connect.
    pub(crate) fn start(&mut self, port: u16) {
        self.error = None;
        let listener = match TcpListener::bind(("127.0.0.1", port)) {
            Ok(listener) => listener,
            Err(error) => {
                self.error = Some(format!("port {port}: {error}"));
                return;
            }
        };
        let local = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| format!("127.0.0.1:{port}"));
        if listener.set_nonblocking(true).is_err() {
            self.error = Some("could not set non-blocking".to_owned());
            return;
        }
        self.stop.store(false, Ordering::SeqCst);
        let hits = self.hits.clone();
        let stop = self.stop.clone();
        let token = self.token.clone();
        let thread = std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, peer)) => {
                        // On macOS the stream takes over the mode of the listener, and a
                        // request that came a moment after its connection was lost. The
                        // limit is short because `stop` joins this thread from the window.
                        if stream.set_nonblocking(false).is_err()
                            || stream
                                .set_read_timeout(Some(Duration::from_millis(500)))
                                .is_err()
                        {
                            continue;
                        }
                        let mut buf = [0_u8; 2048];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let head = String::from_utf8_lossy(&buf[..n]);
                        let first = head.lines().next().unwrap_or("");
                        if let Some((method, path)) = parse_request_line(first) {
                            hits.lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push(Hit {
                                    ts_ms: now_ms(),
                                    method,
                                    path,
                                    source: peer.to_string(),
                                });
                        }
                        let body = format!("{token}\n");
                        let _ = write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(120));
                    }
                    Err(_) => break,
                }
            }
        });
        self.thread = Some(thread);
        self.bound = Some(local);
    }

    pub(crate) fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.bound = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop();
    }
}

// ── overlay ──────────────────────────────────────────────────────────────────

impl Browser {
    pub(crate) fn collaborator_overlay(
        &self,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> Option<gpui::AnyElement> {
        let collab = self.collaborator.as_ref()?;
        let lang = self.lang;
        let hover = theme.chrome_hover;
        let listening = collab.listening();
        let hits = collab.hits();

        let probe_url = collab
            .bound_addr()
            .map(|addr| format!("http://{addr}/{}", collab.token()))
            .unwrap_or_else(|| format!("http://127.0.0.1:<port>/{}", collab.token()));

        let toggle = div()
            .id("collab-toggle")
            .px(px(14.0))
            .py(px(5.0))
            .rounded(px(6.0))
            .text_size(px(12.0))
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .cursor_pointer()
            .bg(if listening {
                theme.status_error
            } else {
                theme.accent
            })
            .text_color(gpui::white())
            .hover(|s| s.opacity(0.9))
            .child(lang.t(if listening {
                "collab.stop"
            } else {
                "collab.start"
            }))
            .on_click(cx.listener(|this, _, _, cx| this.toggle_collaborator(cx)));

        let hit_rows: Vec<gpui::AnyElement> = hits
            .iter()
            .rev()
            .enumerate()
            .map(|(i, hit)| {
                div()
                    .id(("collab-hit", i))
                    .flex()
                    .items_center()
                    .px(px(4.0))
                    .py(px(2.0))
                    .text_size(px(12.0))
                    .font_family("Menlo")
                    .text_color(theme.text)
                    .child(
                        div()
                            .w(px(90.0))
                            .flex_none()
                            .text_color(theme.text_dim)
                            .child(fmt_time(hit.ts_ms)),
                    )
                    .child(div().w(px(64.0)).flex_none().child(hit.method.clone()))
                    .child(div().flex_1().min_w_0().truncate().child(hit.path.clone()))
                    .child(
                        div()
                            .w(px(150.0))
                            .flex_none()
                            .truncate()
                            .text_color(theme.text_dim)
                            .child(hit.source.clone()),
                    )
                    .into_any_element()
            })
            .collect();

        let empty = hits.is_empty();
        let card = div()
            .w(px(640.0))
            .h(px(480.0))
            .flex()
            .flex_col()
            .gap(px(10.0))
            .p(px(14.0))
            .rounded(px(10.0))
            .bg(theme.bg)
            .border_1()
            .border_color(theme.border)
            .shadow_lg()
            .occlude()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child(lang.t("collab.title")),
                    )
                    .child(
                        div()
                            .id("collab-close")
                            .px(px(6.0))
                            .py(px(2.0))
                            .rounded(px(4.0))
                            .text_color(theme.text_dim)
                            .cursor_pointer()
                            .hover(move |s| s.bg(hover))
                            .on_click(cx.listener(|this, _, _, cx| this.close_collaborator(cx)))
                            .child("✕"),
                    ),
            )
            .child(
                div()
                    .text_size(px(12.0))
                    .text_color(theme.text_dim)
                    .child(lang.t("collab.localOnly")),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .text_size(px(12.0))
                    .child(
                        div()
                            .flex_none()
                            .text_color(theme.text_dim)
                            .child(lang.t("collab.port")),
                    )
                    .child(
                        div()
                            .w(px(80.0))
                            .px(px(6.0))
                            .py(px(4.0))
                            .bg(theme.surface_2)
                            .border_1()
                            .border_color(theme.border_2)
                            .rounded(px(5.0))
                            .font_family("Menlo")
                            .child(collab.port.clone()),
                    )
                    .child(toggle),
            )
            .when_some(collab.error(), |col, error| {
                col.child(
                    div()
                        .text_size(px(12.0))
                        .text_color(theme.status_error)
                        .child(error),
                )
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .px(px(8.0))
                            .py(px(5.0))
                            .bg(theme.surface_2)
                            .border_1()
                            .border_color(theme.border_2)
                            .rounded(px(5.0))
                            .text_size(px(12.0))
                            .font_family("Menlo")
                            .text_color(if listening {
                                theme.text
                            } else {
                                theme.text_dim
                            })
                            .truncate()
                            .child(probe_url.clone()),
                    )
                    .child(
                        div()
                            .id("collab-copy")
                            .px(px(10.0))
                            .py(px(5.0))
                            .rounded(px(5.0))
                            .border_1()
                            .border_color(theme.border_2)
                            .text_size(px(12.0))
                            .text_color(theme.text_2)
                            .cursor_pointer()
                            .hover(move |s| s.bg(hover))
                            .child(lang.t("collab.copy"))
                            .on_click(cx.listener(move |_, _, _, cx| {
                                cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                    probe_url.clone(),
                                ));
                            })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .border_b_1()
                    .border_color(theme.border)
                    .pb(px(2.0))
                    .text_size(px(11.0))
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(theme.text_dim)
                    .child(
                        div()
                            .w(px(90.0))
                            .flex_none()
                            .px(px(4.0))
                            .child(lang.t("collab.colTime")),
                    )
                    .child(
                        div()
                            .w(px(64.0))
                            .flex_none()
                            .px(px(4.0))
                            .child(lang.t("collab.colMethod")),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .px(px(4.0))
                            .child(lang.t("collab.colPath")),
                    )
                    .child(
                        div()
                            .w(px(150.0))
                            .flex_none()
                            .px(px(4.0))
                            .child(lang.t("collab.colSource")),
                    ),
            )
            .child(
                div()
                    .id("collab-hits")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .when(empty, |list| {
                        list.child(
                            div()
                                .p(px(10.0))
                                .text_size(px(12.0))
                                .text_color(theme.text_dim)
                                .child(lang.t(if listening {
                                    "collab.waiting"
                                } else {
                                    "collab.idle"
                                })),
                        )
                    })
                    .children(hit_rows),
            );

        Some(
            div()
                .absolute()
                .inset_0()
                .flex()
                .items_start()
                .justify_center()
                .pt(px(64.0))
                .bg(gpui::rgba(0x00000066))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _: &MouseDownEvent, _, cx| this.close_collaborator(cx)),
                )
                .child(card)
                .into_any_element(),
        )
    }
}

/// `HH:MM:SS` from epoch milliseconds (local-ish, UTC seconds of day).
fn fmt_time(ms: u64) -> String {
    let secs = ms / 1000;
    let (h, m, s) = ((secs / 3600) % 24, (secs / 60) % 60, secs % 60);
    format!("{h:02}:{m:02}:{s:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_request_line_reads_method_and_path() {
        assert_eq!(
            parse_request_line("GET /rvr123/x?a=1 HTTP/1.1"),
            Some(("GET".into(), "/rvr123/x?a=1".into()))
        );
        assert_eq!(
            parse_request_line("post /hook HTTP/1.0"),
            Some(("POST".into(), "/hook".into()))
        );
    }

    #[test]
    fn parse_request_line_rejects_garbage() {
        assert_eq!(parse_request_line(""), None);
        assert_eq!(parse_request_line("GET"), None);
        assert_eq!(parse_request_line("\r\n"), None);
    }

    /// What the listener recorded for a client that connects and asks after `pause`.
    fn hits_of_a_client(pause: Duration) -> Vec<Hit> {
        let mut listener = Listener::new("rvrtest".into());
        listener.start(0);
        let address = listener.bound_addr().expect("a free port").to_owned();
        let mut stream = std::net::TcpStream::connect(address).unwrap();
        std::thread::sleep(pause);
        let _ = write!(stream, "GET /rvrtest/callback HTTP/1.1\r\nHost: x\r\n\r\n");
        // The hit is recorded before the answer.
        let _ = stream.read_to_end(&mut Vec::new());
        listener.hits()
    }

    #[test]
    fn listener_records_a_real_loopback_hit() {
        let hits = hits_of_a_client(Duration::ZERO);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].method, "GET");
        assert_eq!(hits[0].path, "/rvrtest/callback");
    }

    /// The accept loop looks every 120 ms, so the connection is taken before the request
    /// is there.
    #[test]
    fn listener_records_a_request_that_comes_after_its_connection() {
        assert_eq!(hits_of_a_client(Duration::from_millis(150)).len(), 1);
    }
}
