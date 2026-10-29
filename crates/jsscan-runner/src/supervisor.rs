//! Running scans one at a time, on one thread.
//!
//! This is deliberately the smallest thing that is not a lie. It runs a queued scan,
//! moves it `crawling → done|error`, and accepts more work while it does. It does not
//! cancel, does not resume, and does not remember the queue across a restart — those
//! are features with failure modes of their own, and a half-built version of any of
//! them is worse than the gap it pretends to fill.
//!
//! Why one thread rather than a pool: a scanner's cost is the target's, not the
//! scanner's, and two concurrent scans against the same host double the request rate
//! the operator agreed to. Concurrency here is a pacing decision, not a performance one.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use jsscan_core::model::Status;
use jsscan_crawl::fetch::Fetched;
use jsscan_store::Store;

use crate::{hub::Hub, run_scan, run_scan_with_hub, ScanOptions};

/// One scan to run.
#[derive(Debug, Clone)]
pub struct Job {
    pub scan_id: String,
    pub options: ScanOptions,
    pub seeds: Vec<String>,
}

/// What the worker did with a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Completion {
    Done,
    Failed(String),
}

/// The fetch the worker uses. Injected so the queue can be tested without a network.
pub type Fetch = Box<dyn Fn(&str) -> io::Result<Fetched> + Send + Sync>;

/// A queue with one worker.
pub struct Queue {
    sender: Sender<Job>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    /// Completions, in the order the worker finished them.
    events: Arc<Mutex<VecDeque<(String, Completion)>>>,
    /// Scans the worker is running right now. Deleting a running scan is refused: the
    /// worker still owns rows that the delete would pull out from under it.
    running: Arc<Mutex<std::collections::HashSet<String>>>,
}

impl Queue {
    /// Start the worker.
    pub fn start(store: Store, fetch: Fetch) -> Self {
        Self::start_with_hub(store, fetch, None)
    }

    /// Start the worker with a hub, so a scan started here reports progress to live
    /// subscribers as well as to the store.
    pub fn start_with_hub(store: Store, fetch: Fetch, hub: Option<Hub>) -> Self {
        let (sender, receiver) = channel::<Job>();
        let stop = Arc::new(AtomicBool::new(false));
        let events: Arc<Mutex<VecDeque<(String, Completion)>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let running: Arc<Mutex<std::collections::HashSet<String>>> =
            Arc::new(Mutex::new(std::collections::HashSet::new()));

        let worker_stop = Arc::clone(&stop);
        let worker_events = Arc::clone(&events);
        let worker_running = Arc::clone(&running);
        let handle = std::thread::spawn(move || {
            worker(
                store,
                fetch,
                receiver,
                worker_stop,
                worker_events,
                worker_running,
                hub,
            );
        });

        Self {
            sender,
            stop,
            handle: Some(handle),
            events,
            running,
        }
    }

    /// Queue a scan. Returns false once the worker is gone.
    pub fn submit(&self, job: Job) -> bool {
        self.sender.send(job).is_ok()
    }

    /// Whether the worker is running this scan right now.
    pub fn is_running(&self, scan_id: &str) -> bool {
        self.running
            .lock()
            .map(|running| running.contains(scan_id))
            .unwrap_or(false)
    }

    /// Completions so far; draining is the caller's choice.
    pub fn completions(&self) -> Vec<(String, Completion)> {
        self.events
            .lock()
            .map(|queue| queue.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Ask the worker to stop and wait for it.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Dropping the sender closes the channel, which wakes a blocked worker.
        let (dead, _) = channel();
        self.sender = dead;
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn worker(
    store: Store,
    fetch: Fetch,
    receiver: Receiver<Job>,
    stop: Arc<AtomicBool>,
    events: Arc<Mutex<VecDeque<(String, Completion)>>>,
    running: Arc<Mutex<std::collections::HashSet<String>>>,
    hub: Option<Hub>,
) {
    while !stop.load(Ordering::Relaxed) {
        let job = match receiver.recv_timeout(Duration::from_millis(50)) {
            Ok(job) => job,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        };

        let _ = store.set_status(&job.scan_id, Status::Crawling, "");
        if let Ok(mut set) = running.lock() {
            set.insert(job.scan_id.clone());
        }
        let outcome = match &hub {
            Some(hub) => run_scan_with_hub(
                &store,
                &job.scan_id,
                &job.options,
                &job.seeds,
                hub,
                |url, _headers| fetch(url),
            ),
            None => run_scan(&store, &job.scan_id, &job.options, &job.seeds, |url| {
                fetch(url)
            }),
        };

        let completion = match outcome {
            Ok(_) => Completion::Done,
            Err(error) => {
                // The row says what went wrong; a scan that failed silently is a scan
                // the operator will retry without knowing why it never finished. The
                // terminal frame is published here because the pipeline's failure paths
                // deliberately do not publish one.
                let _ = store.set_status(&job.scan_id, Status::Error, &error);
                if let Some(hub) = &hub {
                    crate::hub::Publisher::new(&store, Some(hub), &job.scan_id).done(&error);
                }
                Completion::Failed(error)
            }
        };

        if let Ok(mut set) = running.lock() {
            set.remove(&job.scan_id);
        }
        if let Ok(mut queue) = events.lock() {
            queue.push_back((job.scan_id.clone(), completion));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::model::Options;
    use serde_json::json;

    fn temp_store(tag: &str) -> (Store, std::path::PathBuf) {
        let path =
            std::env::temp_dir().join(format!("jsscan-queue-{tag}-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        (Store::open(&path).expect("open"), path)
    }

    fn token_page() -> Fetched {
        Fetched {
            status: 200,
            headers: jsscan_crawl::http1::Head {
                status: 200,
                headers: vec![("content-type".to_string(), "text/html".to_string())],
            },
            body: br#"const t = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";"#.to_vec(),
            body_hash: "hash".to_string(),
        }
    }

    #[test]
    fn a_submitted_scan_is_run_to_completion() {
        let (store, path) = temp_store("run");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("q1", &options).expect("create");

        let queue = Queue::start(store.clone(), Box::new(|_url| Ok(token_page())));
        assert!(queue.submit(Job {
            scan_id: "q1".to_string(),
            options: ScanOptions {
                domain: "a.test".to_string(),
                max_requests: 5,
                enumerate: false,
                auth_headers: Vec::new(),
                second_headers: Vec::new(),
            },
            seeds: vec!["https://a.test/".to_string()],
        }));

        // Poll rather than sleep-and-hope: the worker is a thread.
        let mut finished = None;
        for _ in 0..200 {
            if let Some((_, completion)) = queue.completions().into_iter().next() {
                finished = Some(completion);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        queue.stop();

        assert_eq!(
            finished,
            Some(Completion::Done),
            "the queue must report completion"
        );
        let rows = jsscan_store::load_secrets(&store, "q1").expect("load");
        assert_eq!(rows.len(), 1, "the worker scanned the page it fetched");

        let _ = std::fs::remove_file(&path);
    }
}
