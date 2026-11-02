//! Event fan-out for SSE and JSONL subscribers, and the progress persistence rule.
//!
//! Ported from `internal/platform/hub.go`. A scan emits progress at crawl pace, and two
//! consumers care: the dashboard's SSE stream and the operator's JSONL stream. Both are
//! in-process subscribers, so the hub is a map of channels behind one mutex.
//!
//! Two deliberate differences from Go:
//!
//! - **No drops.** Go keeps a bounded channel and evicts the oldest frame for a slow
//!   subscriber. Rust's `std` channel is unbounded and a stalled subscriber would
//!   accumulate; but the writer on the other end drains continuously and a closed socket
//!   drops its receiver, which prunes the subscription on the next publish. Losing the
//!   newest progress frame is the worse failure for a dashboard.
//! - **Persisted frames are coalesced.** The store has one writer, and a progress UPDATE is
//!   a write on the connection the crawl's batch writer and every dashboard read need. A
//!   non-terminal frame is written at most once a second; a terminal frame always writes
//!   and clears the throttle, so a finished scan never leaves a stale row.

use std::collections::HashMap;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jsscan_core::model::Event;
use jsscan_store::Store;
use serde::Serialize;
use serde_json::json;

/// The non-terminal progress write interval.
pub const PROGRESS_PERSIST_INTERVAL: Duration = Duration::from_secs(1);

/// One JSONL stream event. The wire shape is Go's: a type tag, a timestamp, the scan and
/// its domain, and a free-form payload.
#[derive(Debug, Clone, Serialize)]
pub struct StreamEvent {
    pub r#type: String,
    pub timestamp: String,
    pub scan_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl StreamEvent {
    pub fn new(kind: &str, scan_id: &str) -> Self {
        Self {
            r#type: kind.to_string(),
            timestamp: rfc3339_now(),
            scan_id: scan_id.to_string(),
            domain: String::new(),
            data: None,
        }
    }

    pub fn with_domain(mut self, domain: &str) -> Self {
        self.domain = domain.to_string();
        self
    }

    pub fn with_data(mut self, data: serde_json::Value) -> Self {
        self.data = Some(data);
        self
    }
}

#[derive(Clone)]
pub struct Hub {
    inner: Arc<Mutex<Inner>>,
}

struct Inner {
    events: HashMap<String, Vec<(u64, Sender<Event>)>>,
    jsonl: HashMap<String, Vec<(u64, Sender<StreamEvent>)>>,
    next: u64,
}

impl Default for Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Hub {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                events: HashMap::new(),
                jsonl: HashMap::new(),
                next: 0,
            })),
        }
    }

    /// Subscribe to a scan's progress frames. The returned guard unsubscribes on drop.
    pub fn subscribe(&self, scan_id: &str) -> (Receiver<Event>, Subscription) {
        let (sender, receiver) = channel();
        let token = self.insert(scan_id, sender);
        (
            receiver,
            Subscription {
                hub: self.clone(),
                scan_id: scan_id.to_string(),
                token,
                jsonl: false,
            },
        )
    }

    /// Subscribe to a scan's JSONL stream.
    pub fn subscribe_jsonl(&self, scan_id: &str) -> (Receiver<StreamEvent>, Subscription) {
        let (sender, receiver) = channel();
        let token = self.insert_jsonl(scan_id, sender);
        (
            receiver,
            Subscription {
                hub: self.clone(),
                scan_id: scan_id.to_string(),
                token,
                jsonl: true,
            },
        )
    }

    fn insert(&self, scan_id: &str, sender: Sender<Event>) -> u64 {
        let mut inner = lock(&self.inner);
        inner.next += 1;
        let token = inner.next;
        inner
            .events
            .entry(scan_id.to_string())
            .or_default()
            .push((token, sender));
        token
    }

    fn insert_jsonl(&self, scan_id: &str, sender: Sender<StreamEvent>) -> u64 {
        let mut inner = lock(&self.inner);
        inner.next += 1;
        let token = inner.next;
        inner
            .jsonl
            .entry(scan_id.to_string())
            .or_default()
            .push((token, sender));
        token
    }

    /// Fan one progress frame out to its subscribers. A send failure means the receiver is
    /// gone, and the subscription is pruned here rather than surviving as a dead entry.
    pub fn publish(&self, scan_id: &str, event: &Event) {
        let mut inner = lock(&self.inner);
        let Some(subscribers) = inner.events.get_mut(scan_id) else {
            return;
        };
        subscribers.retain(|(_, sender)| sender.send(event.clone()).is_ok());
        if subscribers.is_empty() {
            inner.events.remove(scan_id);
        }
    }

    pub fn publish_jsonl(&self, scan_id: &str, event: &StreamEvent) {
        let mut inner = lock(&self.inner);
        let Some(subscribers) = inner.jsonl.get_mut(scan_id) else {
            return;
        };
        subscribers.retain(|(_, sender)| sender.send(event.clone()).is_ok());
        if subscribers.is_empty() {
            inner.jsonl.remove(scan_id);
        }
    }

    pub fn subscriber_count(&self, scan_id: &str) -> usize {
        let inner = lock(&self.inner);
        inner.events.get(scan_id).map_or(0, Vec::len) + inner.jsonl.get(scan_id).map_or(0, Vec::len)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Unsubscribes on drop, which is what makes a vanished dashboard connection cheap.
pub struct Subscription {
    hub: Hub,
    scan_id: String,
    token: u64,
    jsonl: bool,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut inner = lock(&self.hub.inner);
        if self.jsonl {
            if let Some(subscribers) = inner.jsonl.get_mut(&self.scan_id) {
                subscribers.retain(|(token, _)| *token != self.token);
                if subscribers.is_empty() {
                    inner.jsonl.remove(&self.scan_id);
                }
            }
        } else if let Some(subscribers) = inner.events.get_mut(&self.scan_id) {
            subscribers.retain(|(token, _)| *token != self.token);
            if subscribers.is_empty() {
                inner.events.remove(&self.scan_id);
            }
        }
    }
}

/// The per-run progress emitter: persists a snapshot at most once a second and fans the
/// frame out to the hub.
pub struct Publisher<'a> {
    store: &'a Store,
    hub: Option<&'a Hub>,
    scan_id: String,
    last_persist: Mutex<Option<Instant>>,
}

impl<'a> Publisher<'a> {
    pub fn new(store: &'a Store, hub: Option<&'a Hub>, scan_id: &str) -> Self {
        Self {
            store,
            hub,
            scan_id: scan_id.to_string(),
            last_persist: Mutex::new(None),
        }
    }

    /// Emit one progress frame.
    pub fn emit(&self, stage: &str, pct: i64, message: &str) {
        self.emit_at(stage, pct, message, Instant::now());
    }

    /// Emit at a supplied instant, so the throttle is testable.
    pub fn emit_at(&self, stage: &str, pct: i64, message: &str, now: Instant) {
        let event = Event {
            stage: stage.to_string(),
            pct,
            message: message.to_string(),
            done: false,
            error: String::new(),
        };
        if self.should_persist(&event, now) {
            let _ = self.store.set_progress(&self.scan_id, &event);
        }
        if let Some(hub) = self.hub {
            hub.publish(&self.scan_id, &event);
            hub.publish_jsonl(
                &self.scan_id,
                &StreamEvent::new("scan_progress", &self.scan_id).with_data(serde_json::json!({
                    "stage": stage,
                    "pct": pct,
                    "message": message,
                })),
            );
        }
    }

    /// A stream frame with no progress semantics: the durable half is the table the
    /// row belongs to, so nothing extra is written to the scan row.
    pub fn publish_jsonl(&self, event: &StreamEvent) {
        if let Some(hub) = self.hub {
            hub.publish_jsonl(&self.scan_id, event);
        }
    }

    /// The terminal frame. Always persisted, so a finished scan never leaves a stale row.
    pub fn done(&self, error: &str) {
        let mut event = Event {
            stage: "done".to_string(),
            pct: 100,
            message: "finished".to_string(),
            done: true,
            error: String::new(),
        };
        if !error.is_empty() {
            event.stage = "error".to_string();
            event.error = error.to_string();
            event.message = error.to_string();
        }
        let _ = self.store.set_progress(&self.scan_id, &event);
        *lock(&self.last_persist) = None;
        if let Some(hub) = self.hub {
            hub.publish(&self.scan_id, &event);
            let stream = if error.is_empty() {
                StreamEvent::new("scan_complete", &self.scan_id)
                    .with_data(serde_json::json!({"duration_ms": 0}))
            } else {
                StreamEvent::new("scan_error", &self.scan_id)
                    .with_data(serde_json::json!({"error": error, "stage": "done"}))
            };
            hub.publish_jsonl(&self.scan_id, &stream);
        }
    }

    /// The stopped terminal frame — distinct from `done`: a stopped scan keeps what it
    /// collected, and the dashboard says so instead of painting a finished run.
    pub fn stopped(&self, message: &str) {
        let event = Event {
            stage: "stopped".to_string(),
            pct: 100,
            message: message.to_string(),
            done: true,
            error: String::new(),
        };
        let _ = self.store.set_progress(&self.scan_id, &event);
        *lock(&self.last_persist) = None;
        if let Some(hub) = self.hub {
            hub.publish(&self.scan_id, &event);
            hub.publish_jsonl(
                &self.scan_id,
                &StreamEvent::new("scan_complete", &self.scan_id)
                    .with_data(json!({"duration_ms": 0})),
            );
        }
    }

    fn should_persist(&self, event: &Event, now: Instant) -> bool {
        let terminal = event.done || event.stage == "error" || event.stage == "stopped";
        let mut last = lock(&self.last_persist);
        if terminal {
            *last = None;
            return true;
        }
        if let Some(previous) = *last {
            if now.duration_since(previous) < PROGRESS_PERSIST_INTERVAL {
                return false;
            }
        }
        *last = Some(now);
        true
    }
}

/// RFC3339 in UTC, seconds precision. Go writes nanoseconds here; a stream consumer parses
/// either, and the fraction would only add noise from a clock the scan does not use.
fn rfc3339_now() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        (rest % 3600) / 60,
        rest % 60
    )
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::model::Options;
    use jsscan_core::testtemp::TestDir;

    fn frame(stage: &str) -> Event {
        Event {
            stage: stage.into(),
            pct: 5,
            message: "working".into(),
            done: false,
            error: String::new(),
        }
    }

    #[test]
    fn a_subscriber_receives_frames_and_unsubscribes_on_drop() {
        let hub = Hub::new();
        let (receiver, subscription) = hub.subscribe("s1");
        hub.publish("s1", &frame("crawling"));
        assert_eq!(receiver.recv().expect("frame").stage, "crawling");
        assert_eq!(hub.subscriber_count("s1"), 1);

        drop(subscription);
        assert_eq!(hub.subscriber_count("s1"), 0);
        hub.publish("s1", &frame("ignored"));
        assert!(receiver.try_recv().is_err(), "no subscriber, no frame");
    }

    #[test]
    fn jsonl_subscribers_are_separate_from_sse_subscribers() {
        let hub = Hub::new();
        let (events, _events_sub) = hub.subscribe("s1");
        let (stream, _stream_sub) = hub.subscribe_jsonl("s1");

        hub.publish("s1", &frame("crawling"));
        hub.publish_jsonl("s1", &StreamEvent::new("scan_progress", "s1"));

        assert_eq!(events.recv().expect("event").stage, "crawling");
        assert!(
            events.try_recv().is_err(),
            "SSE got the frame, not the JSONL one"
        );
        assert_eq!(stream.recv().expect("stream").r#type, "scan_progress");
    }

    #[test]
    fn a_publish_without_subscribers_is_a_no_op() {
        let hub = Hub::new();
        hub.publish("nobody", &frame("crawling"));
        assert_eq!(hub.subscriber_count("nobody"), 0);
    }

    #[test]
    fn progress_persists_once_a_second_and_terminally_always() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: Options =
            serde_json::from_value(serde_json::json!({"domain": "a.test"})).expect("options");
        store.create_scan("p1", &options).expect("create");

        let hub = Hub::new();
        let publisher = Publisher::new(&store, Some(&hub), "p1");
        let start = Instant::now();
        publisher.emit_at("crawling", 5, "first", start);
        publisher.emit_at("crawling", 6, "second", start + Duration::from_millis(10));

        let scan = jsscan_store::read_scan::load_scan_row(&store, "p1")
            .expect("read")
            .expect("found");
        assert_eq!(
            scan.progress.as_ref().map(|event| event.message.as_str()),
            Some("first"),
            "a frame inside the interval must not hit the store"
        );

        publisher.emit_at("crawling", 7, "third", start + Duration::from_secs(2));
        let scan = jsscan_store::read_scan::load_scan_row(&store, "p1")
            .expect("read")
            .expect("found");
        assert_eq!(
            scan.progress.as_ref().map(|event| event.message.as_str()),
            Some("third")
        );

        publisher.done("");
        let scan = jsscan_store::read_scan::load_scan_row(&store, "p1")
            .expect("read")
            .expect("found");
        let progress = scan.progress.expect("terminal frame");
        assert!(progress.done);
        assert_eq!(progress.pct, 100);
    }

    #[test]
    fn an_error_frame_carries_the_message_and_reaches_subscribers() {
        let dir = TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: Options =
            serde_json::from_value(serde_json::json!({"domain": "a.test"})).expect("options");
        store.create_scan("p2", &options).expect("create");

        let hub = Hub::new();
        let (receiver, _subscription) = hub.subscribe("p2");
        let publisher = Publisher::new(&store, Some(&hub), "p2");
        publisher.done("boom");

        let event = receiver.recv().expect("frame");
        assert_eq!(event.stage, "error");
        assert_eq!(event.error, "boom");
        assert!(event.done);
    }
}
