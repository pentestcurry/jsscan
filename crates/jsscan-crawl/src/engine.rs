//! The crawl loop, with its I/O injected.
//!
//! The fetches run on a scoped worker pool — Go's crawler runs twenty goroutines
//! over a job channel for the same reason: a page's latency is the scan's latency.
//! The loop's *logic* is unchanged and still testable without a socket: a URL
//! visited twice, a cap that stops one request late, a stop that loses the
//! pending queue.
//!
//! The order of operations is the design:
//!
//! 1. **Budget before fetch.** The claim is taken before the read, because the cap
//!    exists to bound memory while reading.
//! 2. **Request cap before enqueueing children.** A run that discovers a thousand links
//!    on its last allowed request must not queue them.
//! 3. **Stop is checked between visits**, never inside one, so a visit is either
//!    complete or not started — a half-read body would store a hash of half a page.
//! 4. **Capture on stop** records what was queued and never fetched, so a resume does
//!    not restart from the seeds.
//!
//! Workers share the frontier through a mutex and report finished bodies over a
//! channel; the body consumer (`on_body`) still runs on the calling thread, so the
//! persistence side of a visit stays single-threaded exactly as before.

use std::collections::HashSet;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use crate::budget::{BodyBudget, Cap, RESERVE_BYTES};
use crate::fetch::Fetched;
use crate::frontier::{Frontier, FrontierItem};

/// Crawl workers when the caller does not name a count — Go's default.
pub const DEFAULT_WORKERS: usize = 20;

/// One completed visit, as the caller records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Visit {
    pub url: String,
    pub status: u16,
    pub body_len: usize,
    pub body_hash: String,
}

/// What the loop did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    pub visits: Vec<Visit>,
    /// Queued but never fetched — the resume set.
    pub captured: Vec<FrontierItem>,
    /// Why the loop stopped.
    pub stopped: bool,
    /// True when the request cap ended the run.
    pub capped: bool,
    /// True when the byte budget refused a claim.
    pub exhausted: bool,
    /// Fetch failures, `(url, message)`. Kept because "no visits" and "every fetch
    /// failed" look identical in the counts and mean opposite things.
    pub errors: Vec<(String, String)>,
}

/// What the workers share: the queue, the count of popped-but-unresolved items,
/// and the items a terminating check refused to fetch.
struct Shared {
    frontier: Frontier,
    in_flight: usize,
    returned: Vec<FrontierItem>,
}

/// One finished unit of work, sent back to the calling thread.
enum Message {
    Visited { url: String, fetched: Fetched },
    Failed { url: String, error: String },
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

/// Hand a popped item back without fetching it: the resume set keeps it, and the
/// in-flight count drops so a waiting worker can see the run is over.
fn return_item(shared: &(Mutex<Shared>, Condvar), item: FrontierItem) {
    {
        let mut guard = lock(&shared.0);
        guard.returned.push(item);
        guard.in_flight = guard.in_flight.saturating_sub(1);
    }
    shared.1.notify_all();
}

/// Resolve a popped item that produced no message (a duplicate normalisation).
fn resolve(shared: &(Mutex<Shared>, Condvar)) {
    {
        let mut guard = lock(&shared.0);
        guard.in_flight = guard.in_flight.saturating_sub(1);
    }
    shared.1.notify_all();
}

/// One worker's loop: pop, claim budget, fetch, enqueue children, report.
///
/// `stop`, `capped` and `exhausted` are checked between visits — never inside one —
/// so a visit is either complete or not started.
#[allow(clippy::too_many_arguments)]
fn worker<F, L>(
    shared: &(Mutex<Shared>, Condvar),
    stop: &AtomicBool,
    capped: &AtomicBool,
    exhausted: &AtomicBool,
    requests: &Cap,
    budget: &BodyBudget,
    visited: &Mutex<HashSet<String>>,
    fetch: &F,
    links: &L,
    report: &mpsc::Sender<Message>,
) where
    F: Fn(&str) -> io::Result<Fetched> + Sync,
    L: Fn(&str, &Fetched) -> Vec<(String, u32, u32)> + Sync,
{
    loop {
        // Pop the next item, waiting while other workers have claims in flight.
        // The wait is bounded so a stop raised while every worker idles is still
        // seen; the condvar alone cannot be notified from outside.
        let item = {
            let mut guard = lock(&shared.0);
            loop {
                if stop.load(Ordering::Relaxed)
                    || capped.load(Ordering::Relaxed)
                    || exhausted.load(Ordering::Relaxed)
                {
                    return;
                }
                if let Some(item) = guard.frontier.pop() {
                    guard.in_flight += 1;
                    break item;
                }
                if guard.in_flight == 0 {
                    // Queue empty and nothing in flight: the run is done.
                    return;
                }
                let (next, _) = shared
                    .1
                    .wait_timeout(guard, Duration::from_millis(50))
                    .unwrap_or_else(|error| error.into_inner());
                guard = next;
            }
        };

        if stop.load(Ordering::Relaxed)
            || capped.load(Ordering::Relaxed)
            || exhausted.load(Ordering::Relaxed)
        {
            return_item(shared, item);
            return;
        }
        if !requests.take() {
            capped.store(true, Ordering::Relaxed);
            shared.1.notify_all();
            return_item(shared, item);
            return;
        }
        if budget.reserve().is_none() {
            exhausted.store(true, Ordering::Relaxed);
            shared.1.notify_all();
            return_item(shared, item);
            return;
        }
        if !lock(visited).insert(item.url.clone()) {
            // Already fetched in this run; the frontier dedupes by normalised URL, so
            // reaching here means two different raw URLs normalised the same way.
            resolve(shared);
            continue;
        }

        match fetch(&item.url) {
            Ok(fetched) => {
                // Refund what the body did not use, so a run of small pages does not
                // exhaust the aggregate budget.
                let claim = RESERVE_BYTES;
                let used = fetched.body.len() as i64;
                budget.refund(claim - used.min(claim));

                // Children enter the shared queue as soon as they are known; the
                // body itself goes to the caller's thread for recording.
                for (url, priority, depth) in links(&item.url, &fetched) {
                    {
                        let mut guard = lock(&shared.0);
                        guard.frontier.push(FrontierItem {
                            url,
                            host: item.host.clone(),
                            scheme: item.scheme.clone(),
                            source: item.url.clone(),
                            depth,
                            priority,
                        });
                    }
                    shared.1.notify_all();
                }
                let _ = report.send(Message::Visited {
                    url: item.url.clone(),
                    fetched,
                });
            }
            Err(error) => {
                // A failed fetch refunds the whole claim and is not a visit: the
                // caller's record should not claim a body it never read.
                budget.refund(RESERVE_BYTES);
                let _ = report.send(Message::Failed {
                    url: item.url.clone(),
                    error: error.to_string(),
                });
            }
        }
        resolve(shared);
    }
}

/// Run the loop until the frontier empties, the cap is hit, the budget is spent, or
/// `stop` is set.
///
/// `workers` is the fetch pool size; `0` means [`DEFAULT_WORKERS`]. `fetch`
/// performs one request; `links` returns the children a body names, as
/// `(url, priority, depth)`. Both are injected so the loop can be tested with canned
/// answers. `fetch` and `links` must be shareable: every worker calls them.
#[allow(clippy::too_many_arguments)]
pub fn run_with<F, L, B>(
    frontier: &mut Frontier,
    budget: &BodyBudget,
    requests: &Cap,
    stop: &AtomicBool,
    workers: usize,
    fetch: F,
    links: L,
    mut on_body: B,
) -> Outcome
where
    F: Fn(&str) -> io::Result<Fetched> + Sync,
    L: Fn(&str, &Fetched) -> Vec<(String, u32, u32)> + Sync,
    B: FnMut(&str, &Fetched),
{
    let worker_count = if workers == 0 {
        DEFAULT_WORKERS
    } else {
        workers
    };
    let shared: (Mutex<Shared>, Condvar) = (
        Mutex::new(Shared {
            frontier: std::mem::take(frontier),
            in_flight: 0,
            returned: Vec::new(),
        }),
        Condvar::new(),
    );
    let visited: Mutex<HashSet<String>> = Mutex::new(HashSet::new());
    let capped = AtomicBool::new(false);
    let exhausted = AtomicBool::new(false);
    let (tx, rx) = mpsc::channel::<Message>();

    let mut outcome = Outcome::default();
    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            let report = tx.clone();
            let shared_ref = &shared;
            let stop_ref = stop;
            let capped_ref = &capped;
            let exhausted_ref = &exhausted;
            let requests_ref = requests;
            let budget_ref = budget;
            let visited_ref = &visited;
            let fetch_ref = &fetch;
            let links_ref = &links;
            scope.spawn(move || {
                worker(
                    shared_ref,
                    stop_ref,
                    capped_ref,
                    exhausted_ref,
                    requests_ref,
                    budget_ref,
                    visited_ref,
                    fetch_ref,
                    links_ref,
                    &report,
                )
            });
        }
        drop(tx);

        // The body consumer stays on this thread: persistence order is the order
        // bodies complete, and every store call remains single-threaded.
        while let Ok(message) = rx.recv() {
            match message {
                Message::Visited { url, fetched } => {
                    outcome.visits.push(Visit {
                        url: url.clone(),
                        status: fetched.status,
                        body_len: fetched.body.len(),
                        body_hash: fetched.body_hash.clone(),
                    });
                    on_body(&url, &fetched);
                }
                Message::Failed { url, error } => {
                    outcome.errors.push((url, error));
                }
            }
        }
    });

    outcome.stopped = stop.load(Ordering::Relaxed);
    outcome.capped = capped.load(Ordering::Relaxed);
    outcome.exhausted = exhausted.load(Ordering::Relaxed);

    // Everything still queued — plus the items workers popped but refused to fetch —
    // is the resume set, re-ordered through a fresh frontier so priority survives.
    let mut tail = Frontier::new();
    {
        let mut guard = lock(&shared.0);
        for item in std::mem::take(&mut guard.returned) {
            tail.push(item);
        }
        for item in guard.frontier.capture() {
            tail.push(item);
        }
    }
    outcome.captured = tail.capture();

    outcome
}

/// The loop without a body consumer.
pub fn run<F, L>(
    frontier: &mut Frontier,
    budget: &BodyBudget,
    requests: &Cap,
    stop: &AtomicBool,
    workers: usize,
    fetch: F,
    links: L,
) -> Outcome
where
    F: Fn(&str) -> io::Result<Fetched> + Sync,
    L: Fn(&str, &Fetched) -> Vec<(String, u32, u32)> + Sync,
{
    run_with(
        frontier,
        budget,
        requests,
        stop,
        workers,
        fetch,
        links,
        |_, _| {},
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http1::Head;

    fn item(url: &str) -> FrontierItem {
        FrontierItem {
            url: url.to_string(),
            host: "a.test".to_string(),
            scheme: "https".to_string(),
            source: "seed".to_string(),
            depth: 0,
            priority: 20,
        }
    }

    fn response(body: &str) -> Fetched {
        Fetched {
            status: 200,
            headers: Head {
                status: 200,
                headers: Vec::new(),
            },
            body: body.as_bytes().to_vec(),
            body_hash: format!("hash:{}", body.len()),
        }
    }

    fn frontier(urls: &[&str]) -> Frontier {
        let mut frontier = Frontier::new();
        for url in urls {
            frontier.push(item(url));
        }
        frontier
    }

    #[test]
    fn every_queued_url_is_visited_once() {
        let mut frontier = frontier(&["https://a.test/1", "https://a.test/2"]);
        let outcome = run(
            &mut frontier,
            &BodyBudget::new(),
            &Cap::new(10),
            &AtomicBool::new(false),
            2,
            |_url| Ok(response("body")),
            |_, _| Vec::new(),
        );
        assert_eq!(outcome.visits.len(), 2);
        assert!(outcome.captured.is_empty());
        assert!(!outcome.capped && !outcome.exhausted && !outcome.stopped);
    }

    #[test]
    fn the_request_cap_stops_the_run_and_keeps_the_rest() {
        let mut frontier = frontier(&["https://a.test/1", "https://a.test/2", "https://a.test/3"]);
        let outcome = run(
            &mut frontier,
            &BodyBudget::new(),
            &Cap::new(2),
            &AtomicBool::new(false),
            2,
            |_url| Ok(response("body")),
            |_, _| Vec::new(),
        );
        assert_eq!(outcome.visits.len(), 2, "the cap is honoured exactly");
        assert!(outcome.capped);
        assert_eq!(outcome.captured.len(), 1, "the third is left for a resume");
    }

    #[test]
    fn a_stop_captures_the_queue_including_the_item_it_had_popped() {
        let mut frontier = frontier(&["https://a.test/1", "https://a.test/2"]);
        let stop = AtomicBool::new(true);
        let outcome = run(
            &mut frontier,
            &BodyBudget::new(),
            &Cap::new(10),
            &stop,
            2,
            |_url| Ok(response("body")),
            |_, _| Vec::new(),
        );
        assert!(outcome.stopped);
        assert!(outcome.visits.is_empty(), "nothing is fetched after a stop");
        assert_eq!(outcome.captured.len(), 2, "both URLs are resumable");
    }

    #[test]
    fn discovered_links_are_followed() {
        let mut frontier = frontier(&["https://a.test/1"]);
        let outcome = run(
            &mut frontier,
            &BodyBudget::new(),
            &Cap::new(10),
            &AtomicBool::new(false),
            2,
            |_url| Ok(response("body")),
            |url, _| {
                if url.ends_with("/1") {
                    vec![("https://a.test/found".to_string(), 20, 1)]
                } else {
                    Vec::new()
                }
            },
        );
        assert_eq!(outcome.visits.len(), 2, "the discovered link is visited");
        assert!(outcome
            .visits
            .iter()
            .any(|visit| visit.url == "https://a.test/found"));
    }

    #[test]
    fn a_failed_fetch_is_not_recorded_as_a_visit() {
        let mut frontier = frontier(&["https://a.test/1"]);
        let outcome = run(
            &mut frontier,
            &BodyBudget::new(),
            &Cap::new(10),
            &AtomicBool::new(false),
            2,
            |_url| Err(io::Error::new(io::ErrorKind::TimedOut, "slow")),
            |_, _| Vec::new(),
        );
        assert!(outcome.visits.is_empty(), "a timeout is not a page");
    }

    #[test]
    fn two_workers_each_visit_a_start_and_queue_its_child() {
        let mut frontier = frontier(&["https://a.test/1", "https://a.test/2"]);
        let outcome = run(
            &mut frontier,
            &BodyBudget::new(),
            // Two requests buys exactly the two seeds: whatever each discovers
            // stays queued for the resume, which is what "queued" means here.
            &Cap::new(2),
            &AtomicBool::new(false),
            2,
            |_url| Ok(response("body")),
            |url, _| {
                if url.ends_with("/1") || url.ends_with("/2") {
                    vec![(format!("{url}/child"), 20, 1)]
                } else {
                    Vec::new()
                }
            },
        );
        let visited: Vec<&str> = outcome
            .visits
            .iter()
            .map(|visit| visit.url.as_str())
            .collect();
        assert!(visited.contains(&"https://a.test/1"), "{visited:?}");
        assert!(visited.contains(&"https://a.test/2"), "{visited:?}");
        assert!(outcome.capped);
        assert_eq!(outcome.captured.len(), 2, "both children stay queued");
        let captured: Vec<&str> = outcome
            .captured
            .iter()
            .map(|item| item.url.as_str())
            .collect();
        assert!(captured.contains(&"https://a.test/1/child"), "{captured:?}");
        assert!(captured.contains(&"https://a.test/2/child"), "{captured:?}");
    }
}
