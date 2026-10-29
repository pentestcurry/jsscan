//! The listener: accept, read a head, route, write, close.
//!
//! Connection-per-thread with a hard ceiling. The ceiling is not a performance limit —
//! it is the same denial-of-service guard the Go server needs, because a dashboard that
//! accepts unbounded connections is a target, and this tool is pointed at targets.
//!
//! The head reader is bounded and the request line is the only thing that must parse;
//! an unparseable request gets a 400 rather than a dropped socket, so a client learns
//! why instead of hanging until its own timeout.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate as api;
use crate::App;

/// Largest request head accepted.
const MAX_HEAD: usize = 64 * 1024;
/// How long the accept loop sleeps when nothing is pending.
const IDLE: Duration = Duration::from_millis(5);

/// A bound, not-yet-running server.
pub struct Server {
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    max_connections: usize,
    app: Arc<App>,
}

impl Server {
    /// Bind without starting.
    pub fn bind(address: &str, max_connections: usize, app: App) -> io::Result<Self> {
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            stop: Arc::new(AtomicBool::new(false)),
            max_connections,
            app: Arc::new(app),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// The flag to set from another thread to stop the loop.
    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    /// Accept until stopped.
    pub fn run(self) -> io::Result<()> {
        let active = Arc::new(AtomicUsize::new(0));
        // The listener routes through the stateful app, not the stateless table: a
        // store-backed route that only works in a unit test is not a working route.
        let app = Arc::clone(&self.app);

        while !self.stop.load(Ordering::Relaxed) {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if active.load(Ordering::Relaxed) >= self.max_connections {
                        // Refuse politely rather than dropping: a client that gets 503
                        // knows to retry, one that gets a closed socket does not.
                        let mut stream = stream;
                        let _ = stream.write_all(&api::to_bytes(&api::Response::json(
                            503,
                            serde_json::json!({ "error": "too many connections" }),
                        )));
                        continue;
                    }
                    active.fetch_add(1, Ordering::Relaxed);
                    let counter = Arc::clone(&active);
                    let app = Arc::clone(&app);
                    std::thread::spawn(move || {
                        let _ = serve_connection(stream, &app);
                        counter.fetch_sub(1, Ordering::Relaxed);
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(IDLE);
                }
                Err(error) => return Err(error),
            }
        }

        Ok(())
    }
}

/// Handle one connection.
fn serve_connection(mut stream: TcpStream, app: &App) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let (head, body) = match read_request(&mut stream) {
        Ok(head) => head,
        Err(_) => {
            let _ = stream.write_all(&api::to_bytes(&api::Response::json(
                400,
                serde_json::json!({ "error": "unreadable request" }),
            )));
            return Ok(());
        }
    };

    let response = match parse_request_line(&head) {
        Some(request) => app.handle(&request.with_body(body)),
        None => api::Response::json(400, serde_json::json!({ "error": "bad request line" })),
    };

    stream.write_all(&api::to_bytes(&response))?;
    stream.flush()
}

/// Read the head and, per `Content-Length`, the body.
///
/// The body is read here rather than by the router because the socket is the only place
/// it exists: a router that receives an empty body answers 400 to every POST, and the
/// unit tests that attach a body directly would never notice.
fn read_request(stream: &mut TcpStream) -> io::Result<(String, Vec<u8>)> {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed inside the head",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(index) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let end = index + 4;
            let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
            let mut body = buffer[end..].to_vec();

            let want = content_length(&head).unwrap_or(0);
            while body.len() < want {
                let read = stream.read(&mut chunk)?;
                if read == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..read]);
            }
            body.truncate(want);
            return Ok((head, body));
        }
        if buffer.len() > MAX_HEAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "head too large"));
        }
    }
}

/// `GET /path HTTP/1.1` → a routed request.
fn parse_request_line(head: &str) -> Option<api::Request> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    if !path.starts_with('/') {
        return None;
    }
    Some(api::Request::new(method, path))
}

/// The declared body length, if the request says.
fn content_length(head: &str) -> Option<usize> {
    for line in head.lines().skip(1) {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("content-length") {
            return value.trim().parse().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn start() -> (SocketAddr, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let server = Server::bind("127.0.0.1:0", 8, App::new(None)).expect("bind");
        let address = server.local_addr().expect("addr");
        let stop = server.stop_handle();
        let control = Arc::clone(&stop);
        let handle = std::thread::spawn(move || server.run().expect("run"));
        (address, control, handle)
    }

    fn request(address: SocketAddr, line: &str) -> String {
        let mut stream = TcpStream::connect(address).expect("connect");
        stream
            .write_all(format!("{line}\r\nhost: localhost\r\n\r\n").as_bytes())
            .expect("write");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("read");
        response
    }

    #[test]
    fn a_real_request_gets_a_real_response() {
        let (address, stop, handle) = start();
        let response = request(address, "GET /api/health HTTP/1.1");

        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("\"status\":\"ok\""), "{response}");

        stop.store(true, Ordering::Relaxed);
        handle.join().expect("join");
    }

    #[test]
    fn the_store_backed_route_answers_over_a_socket() {
        let (address, stop, handle) = start();
        let response = request(address, "GET /api/scans HTTP/1.1");

        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            response.contains("\"scans\":[]") || response.contains("\r\n\r\n[]"),
            "{response}"
        );

        stop.store(true, Ordering::Relaxed);
        handle.join().expect("join");
    }

    #[test]
    fn an_unknown_route_is_404_over_the_wire() {
        let (address, stop, handle) = start();
        let response = request(address, "GET /api/nothing HTTP/1.1");
        assert!(response.starts_with("HTTP/1.1 404"), "{response}");

        stop.store(true, Ordering::Relaxed);
        handle.join().expect("join");
    }

    #[test]
    fn the_connection_closes_after_one_response() {
        let (address, stop, handle) = start();
        let mut stream = TcpStream::connect(address).expect("connect");
        stream
            .write_all(b"GET /api/build HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .expect("write");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("read");
        assert!(response.contains("\"build\""), "{response}");

        stop.store(true, Ordering::Relaxed);
        handle.join().expect("join");
    }
}
