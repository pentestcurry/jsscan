//! The two live routes: SSE progress and the JSONL scan stream.
//!
//! Ported from the Go handlers. Both keep the socket open and write frames as they arrive,
//! so they cannot go through the normal `Response` path — that one writes a complete body
//! with a content length and closes. The listener hands a stream plan the raw socket and
//! frames the writes as HTTP/1.1 chunks.
//!
//! The SSE route replays the last persisted frame before it subscribes and closes on a
//! terminal one; a scan already finished answers its terminal frame and closes rather than
//! holding a connection open for a frame that can never come. The JSONL route replays the
//! stored start, names and alive hosts, and then follows the hub — it does not close on the
//! terminal frame, matching Go, because the JSONL consumer may still be reading a backlog.
//!
//! The subscription is taken before the snapshot is read. The other order loses a frame
//! that lands between the two, and a dropped terminal frame looks exactly like a hung scan.

use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use jsscan_core::model::Event;
use jsscan_store::Store;
use serde_json::json;

use crate::app::App;
use crate::{scan_not_found, Request, Response};

/// How long the stream waits before writing a keepalive.
const KEEPALIVE: Duration = Duration::from_secs(10);

/// What a stream body does with the socket: write frames until it returns, at which
/// point the listener writes the terminating chunk.
pub type StreamBody = Box<dyn FnOnce(&mut dyn std::io::Write) -> std::io::Result<()> + Send>;

/// A response the listener writes frame by frame.
pub struct StreamPlan {
    pub status: u16,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: StreamBody,
}

/// Route a live request, or say it is not one.
pub fn plan(app: &App, request: &Request) -> Option<Result<StreamPlan, Response>> {
    let rest = request.path.strip_prefix("/api/scans/")?;
    let (scan_id, kind) = rest.rsplit_once('/')?;
    if kind != "events" && kind != "stream" {
        return None;
    }
    if !request.method.eq_ignore_ascii_case("GET") {
        return Some(Err(Response::text(405, "405 Method Not Allowed\n")));
    }
    let Some(store) = app.store_ref() else {
        return Some(Err(scan_not_found()));
    };
    match store.scan_exists(scan_id) {
        Ok(true) => {}
        Ok(false) => return Some(Err(scan_not_found())),
        Err(error) => {
            return Some(Err(Response::json(
                500,
                json!({ "error": error.to_string() }),
            )))
        }
    }

    if kind == "events" {
        Some(Ok(sse_plan(app, store.clone(), scan_id)))
    } else {
        Some(Ok(jsonl_plan(app, store.clone(), scan_id)))
    }
}

fn sse_plan(app: &App, store: Store, scan_id: &str) -> StreamPlan {
    // The plan outlives the request: the closure owns everything it touches.
    let scan_id = scan_id.to_string();
    // Subscribe before reading the snapshot: a frame that lands between the two reads
    // would otherwise be lost, and a lost terminal frame looks like a hung scan.
    let (receiver, subscription) = app.hub().subscribe(&scan_id);

    let snapshot = jsscan_store::read_scan::load_scan_row(&store, &scan_id)
        .ok()
        .flatten();
    let mut replay: Vec<Event> = Vec::new();
    let mut finished = false;
    if let Some(scan) = &snapshot {
        if let Some(progress) = &scan.progress {
            replay.push(progress.clone());
            if progress.done {
                finished = true;
            }
        }
        if !finished {
            match scan.status.to_lowercase().as_str() {
                "done" => {
                    replay.push(terminal("done", "finished", ""));
                    finished = true;
                }
                "error" => {
                    replay.push(terminal("error", &scan.error, &scan.error));
                    finished = true;
                }
                "stopped" | "cancelled" => {
                    replay.push(terminal("stopped", "stopped — data kept", ""));
                    finished = true;
                }
                _ => {}
            }
        }
    }

    StreamPlan {
        status: 200,
        content_type: "text/event-stream",
        headers: vec![
            ("cache-control", "no-cache".to_string()),
            ("x-accel-buffering", "no".to_string()),
        ],
        body: Box::new(move |out| {
            let _subscription = subscription;
            for event in replay {
                write_sse(out, &event)?;
            }
            if finished {
                return Ok(());
            }
            loop {
                match receiver.recv_timeout(KEEPALIVE) {
                    Ok(event) => {
                        write_sse(out, &event)?;
                        if event.done {
                            return Ok(());
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        // The scan row may have been deleted since the connection opened;
                        // keeping the stream alive would promise frames that cannot come.
                        if !store.scan_exists(&scan_id).unwrap_or(false) {
                            return Ok(());
                        }
                        out.write_all(b": ping\n\n")?;
                        out.flush()?;
                    }
                    Err(RecvTimeoutError::Disconnected) => return Ok(()),
                }
            }
        }),
    }
}

fn jsonl_plan(app: &App, store: Store, scan_id: &str) -> StreamPlan {
    let scan_id = scan_id.to_string();
    let (receiver, subscription) = app.hub().subscribe_jsonl(&scan_id);

    let snapshot = jsscan_store::read_scan::load_scan_row(&store, &scan_id)
        .ok()
        .flatten();
    let names = jsscan_store::load_names(&store, &scan_id).unwrap_or_default();
    let hosts = jsscan_store::load_hosts(&store, &scan_id).unwrap_or_default();

    StreamPlan {
        status: 200,
        content_type: "application/jsonl; charset=utf-8",
        headers: vec![
            ("cache-control", "no-cache".to_string()),
            ("x-accel-buffering", "no".to_string()),
        ],
        body: Box::new(move |out| {
            let _subscription = subscription;
            if let Some(scan) = &snapshot {
                let start = jsscan_runner::StreamEvent::new("scan_start", &scan_id)
                    .with_domain(&scan.domain)
                    .with_data(json!({ "options": scan.options }));
                write_jsonl(out, &start)?;

                for name in &names {
                    let event = jsscan_runner::StreamEvent::new("enum_name", &scan_id)
                        .with_domain(&scan.domain)
                        .with_data(json!({ "name": name.name, "sources": name.sources }));
                    write_jsonl(out, &event)?;
                }
                for host in &hosts {
                    if host.status != "alive" {
                        continue;
                    }
                    let event = jsscan_runner::StreamEvent::new("host_live", &scan_id)
                        .with_domain(&scan.domain)
                        .with_data(serde_json::to_value(host).unwrap_or(serde_json::Value::Null));
                    write_jsonl(out, &event)?;
                }

                if is_terminal(&scan.status) {
                    let kind = if scan.status.eq_ignore_ascii_case("error") {
                        "scan_error"
                    } else {
                        "scan_complete"
                    };
                    let data = if kind == "scan_error" {
                        json!({ "error": scan.error, "stage": scan.status })
                    } else {
                        json!({ "duration_ms": 0 })
                    };
                    write_jsonl(
                        out,
                        &jsscan_runner::StreamEvent::new(kind, &scan_id).with_data(data),
                    )?;
                }
            }

            // Go keeps the JSONL stream open after the replay: a consumer may still be
            // reading a backlog, and the hub carries the live frames.
            loop {
                match receiver.recv_timeout(KEEPALIVE) {
                    Ok(event) => {
                        let bytes = serde_json::to_vec(&event).unwrap_or_default();
                        out.write_all(&bytes)?;
                        out.write_all(b"\n")?;
                        out.flush()?;
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        if !store.scan_exists(&scan_id).unwrap_or(false) {
                            return Ok(());
                        }
                        out.write_all(b"\n")?;
                        out.flush()?;
                    }
                    Err(RecvTimeoutError::Disconnected) => return Ok(()),
                }
            }
        }),
    }
}

fn is_terminal(status: &str) -> bool {
    matches!(
        status.to_lowercase().as_str(),
        "done" | "error" | "stopped" | "cancelled"
    )
}

fn terminal(stage: &str, message: &str, error: &str) -> Event {
    Event {
        stage: stage.to_string(),
        pct: 100,
        message: message.to_string(),
        done: true,
        error: error.to_string(),
    }
}

fn write_sse(out: &mut dyn std::io::Write, event: &Event) -> std::io::Result<()> {
    let body = serde_json::to_vec(event).unwrap_or_default();
    out.write_all(b"data: ")?;
    out.write_all(&body)?;
    out.write_all(b"\n\n")?;
    out.flush()
}

fn write_jsonl(
    out: &mut dyn std::io::Write,
    event: &jsscan_runner::StreamEvent,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(event).unwrap_or_default();
    out.write_all(&body)?;
    out.write_all(b"\n")?;
    out.flush()
}
