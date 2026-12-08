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
/// Largest request body accepted. The dashboard is loopback-only, but a body is
/// still attacker-shaped input on a tool that is pointed at targets: an unbounded
/// `Content-Length` would allocate whatever the client says.
const MAX_BODY: usize = 4 * 1024 * 1024;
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
        Err(error) if error.kind() == io::ErrorKind::FileTooLarge => {
            let _ = stream.write_all(&api::to_bytes(&api::Response::json(
                413,
                serde_json::json!({ "error": "request body too large" }),
            )));
            return Ok(());
        }
        Err(_) => {
            let _ = stream.write_all(&api::to_bytes(&api::Response::json(
                400,
                serde_json::json!({ "error": "unreadable request" }),
            )));
            return Ok(());
        }
    };

    let mut head_only_issued = false;
    let response = match parse_request_line(&head) {
        Some(request) => {
            let head_only = request.method.eq_ignore_ascii_case("HEAD");
            head_only_issued = head_only;
            let request = request.with_body(body).with_headers(&head);
            // The access guard runs before anything else, including the live
            // routes: a refused request never reaches a handler or a socket.
            if let Some(refusal) = api::access_guard(&request.headers) {
                stream.write_all(&api::to_bytes_for(&refusal, head_only))?;
                stream.flush()?;
                return Ok(());
            }
            // The live routes keep the socket open and write frames as they arrive, so
            // they cannot go through the buffered response path.
            match app.stream(&request) {
                Some(Ok(plan)) => {
                    return write_stream(&mut stream, plan);
                }
                Some(Err(response)) => response,
                None => {
                    let mut response = app.handle(&request);
                    // A HEAD is answered by the GET handler with the body suppressed,
                    // the way Go's mux does: same status, same headers, no bytes.
                    if head_only {
                        response.body.clear();
                    }
                    response
                }
            }
        }
        None => api::Response::json(400, serde_json::json!({ "error": "bad request line" })),
    };

    stream.write_all(&api::to_bytes_for(&response, head_only_issued))?;
    stream.flush()
}

/// Write a streaming response: a chunked head, then each frame as the plan produces it.
fn write_stream(stream: &mut TcpStream, plan: api::StreamPlan) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n",
        plan.status,
        if plan.status == 200 { "OK" } else { "Error" },
        plan.content_type
    );
    for (name, value) in &plan.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    for (name, value) in api::SECURITY_HEADERS {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;

    let mut writer = ChunkWriter { inner: stream };
    let result = (plan.body)(&mut writer);
    // The terminating chunk is written even when the body failed: a client that does not
    // see it cannot tell a truncated stream from a finished one.
    writer.finish()?;
    result
}

/// HTTP/1.1 chunked framing over the connection.
struct ChunkWriter<'a> {
    inner: &'a mut TcpStream,
}

impl ChunkWriter<'_> {
    fn finish(&mut self) -> io::Result<()> {
        self.inner.write_all(b"0\r\n\r\n")?;
        self.inner.flush()
    }
}

impl Write for ChunkWriter<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        write!(self.inner, "{:x}\r\n", buffer.len())?;
        self.inner.write_all(buffer)?;
        self.inner.write_all(b"\r\n")?;
        self.inner.flush()?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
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
            if want > MAX_BODY {
                return Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    "request body over the cap",
                ));
            }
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
    let mut lines = head.lines();
    let line = lines.next()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    if !path.starts_with('/') {
        return None;
    }
    let mut request = api::Request::new(method, path);
    for header in lines {
        // The head ends at the first blank line; a trailing empty line is normal.
        if header.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            request
                .headers
                .push((name.trim().to_lowercase(), value.trim().to_string()));
        }
    }
    Some(request)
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
    use jsscan_store::Store;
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
    fn an_oversized_body_is_refused_with_413() {
        let (address, stop, handle) = start();
        let mut stream = TcpStream::connect(address).expect("connect");
        stream
            .write_all(
                format!(
                    "POST /api/scans HTTP/1.1\r\nhost: localhost\r\ncontent-length: {}\r\n\r\n",
                    MAX_BODY + 1
                )
                .as_bytes(),
            )
            .expect("write");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("read");
        assert!(response.starts_with("HTTP/1.1 413"), "{response}");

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

    fn start_with_app(app: App) -> (SocketAddr, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let server = Server::bind("127.0.0.1:0", 8, app).expect("bind");
        let address = server.local_addr().expect("addr");
        let stop = server.stop_handle();
        let control = Arc::clone(&stop);
        let handle = std::thread::spawn(move || server.run().expect("run"));
        (address, control, handle)
    }

    fn scan_app(status: jsscan_core::model::Status) -> (App, jsscan_core::testtemp::TestDir) {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(serde_json::json!({"domain": "example.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");
        store.set_status("s1", status, "").expect("status");
        (App::new(Some(store)), dir)
    }

    #[test]
    fn a_finished_scan_answers_sse_with_its_terminal_frame_and_closes() {
        let (app, _dir) = scan_app(jsscan_core::model::Status::Done);
        let (address, stop, handle) = start_with_app(app);

        let mut stream = TcpStream::connect(address).expect("connect");
        stream
            .write_all(b"GET /api/scans/s1/events HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .expect("write");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("read");

        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(
            response.contains("Content-Type: text/event-stream"),
            "{response}"
        );
        assert!(
            response.contains("Transfer-Encoding: chunked"),
            "{response}"
        );
        assert!(response.contains("data: "), "{response}");
        assert!(response.contains("\"stage\":\"done\""), "{response}");
        assert!(response.contains("\"done\":true"), "{response}");
        assert!(
            response.trim_end().ends_with("0"),
            "the terminating chunk must be written: {response}"
        );

        stop.store(true, Ordering::Relaxed);
        handle.join().expect("join");
    }

    #[test]
    fn an_unknown_scan_does_not_open_a_stream() {
        let (address, stop, handle) = start_with_app(App::new(None));
        let response = request(address, "GET /api/scans/missing/events HTTP/1.1");

        assert!(response.starts_with("HTTP/1.1 404"), "{response}");
        assert!(
            response.contains("\"error\":\"scan not found\""),
            "{response}"
        );

        stop.store(true, Ordering::Relaxed);
        handle.join().expect("join");
    }

    #[test]
    fn the_jsonl_stream_replays_the_start_and_names_before_following_the_hub() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(serde_json::json!({"domain": "example.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");
        store
            .db()
            .execute(
                "INSERT INTO scan_names (scan_id, name, sources_json) VALUES ('s1','a.example.test','[\"ct\"]')",
                [],
            )
            .expect("name");
        let (address, stop, handle) = start_with_app(App::new(Some(store)));

        // The JSONL route deliberately stays open after the replay (Go does the same), so
        // this reads until the replay has been seen and then closes the socket.
        let mut stream = TcpStream::connect(address).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_millis(300)))
            .expect("timeout");
        stream
            .write_all(b"GET /api/scans/s1/stream HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .expect("write");
        let mut response = String::new();
        let mut buffer = [0u8; 4096];
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    response.push_str(&String::from_utf8_lossy(&buffer[..read]));
                    if response.contains("enum_name") {
                        break;
                    }
                }
                // A segment boundary or a quiet moment is not the end of the response.
                Err(_) => {}
            }
        }

        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("application/jsonl"), "{response}");
        assert!(response.contains("\"type\":\"scan_start\""), "{response}");
        assert!(response.contains("\"type\":\"enum_name\""), "{response}");
        assert!(response.contains("a.example.test"), "{response}");

        stop.store(true, Ordering::Relaxed);
        handle.join().expect("join");
    }
}
