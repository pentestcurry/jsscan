//! The crawl loop, with its I/O injected.
//!
//! Single-threaded on purpose: the loop's *logic* is what breaks — a URL visited twice,
//! a cap that stops one request late, a stop that loses the pending queue — and every
//! one of those is testable without a socket or a thread. The concurrency is a later
//! step that changes how `fetch` is called, not what the loop decides.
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

use std::collections::HashSet;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::budget::{BodyBudget, Cap};
use crate::fetch::Fetched;
use crate::frontier::{Frontier, FrontierItem};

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

/// Run the loop until the frontier empties, the cap is hit, the budget is spent, or
/// `stop` is set.
///
/// `fetch` performs one request; `links` returns the children a body names, as
/// `(url, priority, depth)`. Both are injected so the loop can be tested with canned
/// answers.
pub fn run_with<F, L, B>(
    frontier: &mut Frontier,
    budget: &BodyBudget,
    requests: &Cap,
    stop: &AtomicBool,
    mut fetch: F,
    mut links: L,
    mut on_body: B,
) -> Outcome
where
    F: FnMut(&str) -> io::Result<Fetched>,
    L: FnMut(&str, &Fetched) -> Vec<(String, u32, u32)>,
    B: FnMut(&str, &Fetched),
{
    let mut outcome = Outcome::default();
    let mut visited: HashSet<String> = HashSet::new();

    while let Some(item) = frontier.pop() {
        if stop.load(Ordering::Relaxed) {
            outcome.stopped = true;
            // The item we just popped was not fetched; put it at the front of the
            // resume set by capturing first, then pushing it back in.
            // `pop` already removed this item, and re-pushing it would be refused by
            // the frontier's dedupe set — so prepend it to the capture directly
            // instead of losing it.
            let mut captured = vec![item];
            captured.append(&mut frontier.capture());
            outcome.captured = captured;
            return outcome;
        }

        if !requests.take() {
            outcome.capped = true;
            // `pop` already removed this item, and re-pushing it would be refused by
            // the frontier's dedupe set — so prepend it to the capture directly
            // instead of losing it.
            let mut captured = vec![item];
            captured.append(&mut frontier.capture());
            outcome.captured = captured;
            return outcome;
        }

        if budget.reserve().is_none() {
            outcome.exhausted = true;
            // `pop` already removed this item, and re-pushing it would be refused by
            // the frontier's dedupe set — so prepend it to the capture directly
            // instead of losing it.
            let mut captured = vec![item];
            captured.append(&mut frontier.capture());
            outcome.captured = captured;
            return outcome;
        }

        if !visited.insert(item.url.clone()) {
            // Already fetched in this run; the frontier dedupes by normalised URL, so
            // reaching here means two different raw URLs normalised the same way.
            continue;
        }

        match fetch(&item.url) {
            Ok(fetched) => {
                // Refund what the body did not use, so a run of small pages does not
                // exhaust the aggregate budget.
                let claim = crate::budget::RESERVE_BYTES;
                let used = fetched.body.len() as i64;
                budget.refund(claim - used.min(claim));

                outcome.visits.push(Visit {
                    url: item.url.clone(),
                    status: fetched.status,
                    body_len: fetched.body.len(),
                    body_hash: fetched.body_hash.clone(),
                });

                // The body is handed over before it is dropped: the loop is the only
                // place that holds it, so a scanner that cannot see it here can never
                // see it at all.
                on_body(&item.url, &fetched);

                for (url, priority, depth) in links(&item.url, &fetched) {
                    frontier.push(FrontierItem {
                        url,
                        host: item.host.clone(),
                        scheme: item.scheme.clone(),
                        source: item.url.clone(),
                        depth,
                        priority,
                    });
                }
            }
            Err(error) => {
                // A failed fetch refunds the whole claim and is not a visit: the
                // caller's record should not claim a body it never read.
                budget.refund(crate::budget::RESERVE_BYTES);
                outcome.errors.push((item.url.clone(), error.to_string()));
            }
        }
    }

    outcome
}

/// The loop without a body consumer.
pub fn run<F, L>(
    frontier: &mut Frontier,
    budget: &BodyBudget,
    requests: &Cap,
    stop: &AtomicBool,
    fetch: F,
    links: L,
) -> Outcome
where
    F: FnMut(&str) -> io::Result<Fetched>,
    L: FnMut(&str, &Fetched) -> Vec<(String, u32, u32)>,
{
    run_with(frontier, budget, requests, stop, fetch, links, |_, _| {})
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
            |_url| Err(io::Error::new(io::ErrorKind::TimedOut, "slow")),
            |_, _| Vec::new(),
        );
        assert!(outcome.visits.is_empty(), "a timeout is not a page");
    }
}
