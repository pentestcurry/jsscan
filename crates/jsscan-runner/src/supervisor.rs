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

use std::collections::HashMap;

use crate::{hub::Hub, run_scan_cancellable_with_post, ScanOptions};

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

/// The fetch the worker uses: URL and identity headers, so a login's cookies reach the
/// crawl. Injected so the queue can be tested without a network.
pub type Fetch = Arc<dyn Fn(&str, &[(String, String)]) -> io::Result<Fetched> + Send + Sync>;

/// The POST transport for form login and token refresh.
pub type Post =
    Arc<dyn Fn(&str, &str, &[(String, String)], &[u8]) -> io::Result<Fetched> + Send + Sync>;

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
    /// One stop token per running scan. A stop request flips it; the pipeline checks at
    /// stage boundaries and the crawl loop checks at its own.
    cancels: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
    /// Every job handed to `submit`, in order. The worker drains the channel, so
    /// this is the only way a test can inspect what a route queued.
    submitted: Arc<Mutex<Vec<Job>>>,
}

impl Queue {
    /// Start the worker.
    pub fn start(store: Store, fetch: Fetch) -> Self {
        Self::start_with_hub(store, fetch, None)
    }

    /// Start the worker with a hub, so a scan started here reports progress to live
    /// subscribers as well as to the store.
    pub fn start_with_hub(store: Store, fetch: Fetch, hub: Option<Hub>) -> Self {
        Self::start_with_transports(
            store,
            fetch,
            Arc::new(|_, _, _, _| Err(io::Error::other("no POST transport"))),
            hub,
        )
    }

    /// Start the worker with both transports: GET with headers and a POST seam.
    pub fn start_with_transports(store: Store, fetch: Fetch, post: Post, hub: Option<Hub>) -> Self {
        let (sender, receiver) = channel::<Job>();
        let stop = Arc::new(AtomicBool::new(false));
        let events: Arc<Mutex<VecDeque<(String, Completion)>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let running: Arc<Mutex<std::collections::HashSet<String>>> =
            Arc::new(Mutex::new(std::collections::HashSet::new()));
        let cancels: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let submitted: Arc<Mutex<Vec<Job>>> = Arc::new(Mutex::new(Vec::new()));

        let worker_stop = Arc::clone(&stop);
        let worker_events = Arc::clone(&events);
        let worker_running = Arc::clone(&running);
        let worker_cancels = Arc::clone(&cancels);
        let handle = std::thread::spawn(move || {
            worker(
                store,
                fetch,
                post,
                receiver,
                worker_stop,
                worker_events,
                worker_running,
                worker_cancels,
                hub,
            );
        });

        Self {
            sender,
            stop,
            handle: Some(handle),
            events,
            running,
            cancels,
            submitted,
        }
    }

    /// Queue a scan. Returns false once the worker is gone.
    pub fn submit(&self, job: Job) -> bool {
        let sent = self.sender.send(job.clone()).is_ok();
        if sent {
            if let Ok(mut submitted) = self.submitted.lock() {
                submitted.push(job);
            }
        }
        sent
    }

    /// Jobs handed to `submit`, in order — for tests that must see what a route queued.
    pub fn submitted(&self) -> Vec<Job> {
        self.submitted
            .lock()
            .map(|submitted| submitted.clone())
            .unwrap_or_default()
    }

    /// Ask a running scan to stop. Returns false when nothing is running: a
    /// queued-but-not-started scan has no token to flip yet.
    pub fn cancel(&self, scan_id: &str) -> bool {
        let token = self
            .cancels
            .lock()
            .ok()
            .and_then(|cancels| cancels.get(scan_id).cloned());
        match token {
            Some(token) => {
                token.store(true, Ordering::Relaxed);
                true
            }
            None => false,
        }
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

// The worker's inputs are the queue's state: the same list split into a struct would
// only change where it is written.
#[allow(clippy::too_many_arguments)]
fn worker(
    store: Store,
    fetch: Fetch,
    post: Post,
    receiver: Receiver<Job>,
    stop: Arc<AtomicBool>,
    events: Arc<Mutex<VecDeque<(String, Completion)>>>,
    running: Arc<Mutex<std::collections::HashSet<String>>>,
    cancels: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
    hub: Option<Hub>,
) {
    while !stop.load(Ordering::Relaxed) {
        let job = match receiver.recv_timeout(Duration::from_millis(50)) {
            Ok(job) => job,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        };

        if let Err(error) = store.set_status(&job.scan_id, Status::Crawling, "") {
            eprintln!("scan status not stored: {error}");
        }
        if let Ok(mut set) = running.lock() {
            set.insert(job.scan_id.clone());
        }
        let cancel = Arc::new(AtomicBool::new(false));
        if let Ok(mut cancels) = cancels.lock() {
            cancels.insert(job.scan_id.clone(), Arc::clone(&cancel));
        }
        let job_fetch = Arc::clone(&fetch);
        let job_post = Arc::clone(&post);
        let outcome = run_scan_cancellable_with_post(
            &store,
            &job.scan_id,
            &job.options,
            &job.seeds,
            hub.as_ref(),
            cancel,
            move |url, headers| job_fetch(url, headers),
            move |method, url, headers, body| job_post(method, url, headers, body),
        );
        if let Ok(mut cancels) = cancels.lock() {
            cancels.remove(&job.scan_id);
        }

        let completion = match outcome {
            Ok(_) => Completion::Done,
            Err(error) => {
                // The row says what went wrong; a scan that failed silently is a scan
                // the operator will retry without knowing why it never finished. The
                // terminal frame is published here because the pipeline's failure paths
                // deliberately do not publish one.
                if let Err(error) = store.set_status(&job.scan_id, Status::Error, &error) {
                    eprintln!("scan status not stored: {error}");
                }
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

        let queue = Queue::start(store.clone(), Arc::new(|_url, _headers| Ok(token_page())));
        assert!(queue.submit(Job {
            scan_id: "q1".to_string(),
            options: ScanOptions {
                domain: "a.test".to_string(),
                max_requests: 5,
                enumerate: false,
                live: true,
                auth_headers: Vec::new(),
                second_headers: Vec::new(),
                archived_bundles: false,
                workers: 0,
                stall_pages: 0,
                skip_live: false,
                collect_evidence: false,
                probe_resume: false,
                unlimited: false,
            },
            seeds: vec!["https://a.test/".to_string()],
        }));

        // Poll rather than sleep-and-hope: the worker is a thread, and the pipeline now
        // runs the probe and chunk passes after the crawl, so the wait is bounded by
        // work rather than by a fixed delay. Twenty seconds of polling is not a sleep.
        let mut finished = None;
        for _ in 0..2000 {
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
