//! The crawl's budget accounting.
//!
//! Ported from the budget section of `internal/crawl/crawl.go`. Every limit here is a
//! promise to the target and to the operator: the crawl stops rather than runs away.
//!
//! The aggregate body budget is the subtle one. A response is claimed **before** it is
//! read, because the point of the cap is to bound memory while reading — a check after
//! the fact can already have buffered too much. The claim is a fixed 1 MiB; whatever the
//! body did not use is refunded, so a run of small pages does not exhaust the budget.
//!
//! The claim is an atomic compare-and-set loop, not a lock: several workers fetch at
//! once, and the budget must be handed out in one indivisible step.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// Requests per run, charged when a URL is enqueued and again when it is recorded.
pub const MAX_SCAN_REQUESTS: u64 = 5000;
/// Aggregate bytes read across the run.
pub const MAX_TOTAL_BODY_BYTES: i64 = 256 * 1024 * 1024;
/// Claimed up front for each response.
pub const RESERVE_BYTES: i64 = 1024 * 1024;
/// The ordinary per-response window.
pub const MAX_RESPONSE_WINDOW: i64 = 1024 * 1024;
/// The window for JavaScript and HTML, which is where credentials live.
pub const MAX_DOCUMENT_WINDOW: i64 = 8 * 1024 * 1024;
/// Wall-clock cap for the whole crawl.
pub const MAX_SCAN_DURATION_SECS: u64 = 600;
/// Route rows per run.
pub const MAX_SCAN_ROUTE_CANDIDATES: u64 = 20_000;
/// Route rows per JavaScript file.
pub const MAX_JS_ROUTE_CANDIDATES: u64 = 2_000;
/// Data files fetched per run.
pub const MAX_DATA_FILE_FETCHES: u64 = 300;
/// Cross-host scripts fetched per run.
pub const MAX_EXTERNAL_SCRIPTS: u64 = 200;

/// The aggregate body budget.
pub struct BodyBudget {
    used: AtomicI64,
}

impl BodyBudget {
    pub fn new() -> Self {
        Self {
            used: AtomicI64::new(0),
        }
    }

    /// Claim [`RESERVE_BYTES`] for one response, or `None` when the run is spent.
    ///
    /// The claim is returned so the caller can refund what it did not read.
    pub fn reserve(&self) -> Option<i64> {
        let mut current = self.used.load(Ordering::Acquire);
        loop {
            if current + RESERVE_BYTES > MAX_TOTAL_BODY_BYTES {
                return None;
            }
            match self.used.compare_exchange_weak(
                current,
                current + RESERVE_BYTES,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(RESERVE_BYTES),
                Err(actual) => current = actual,
            }
        }
    }

    /// Return the unused part of a claim.
    pub fn refund(&self, amount: i64) {
        if amount <= 0 {
            return;
        }
        self.used.fetch_sub(amount, Ordering::AcqRel);
    }

    pub fn used(&self) -> i64 {
        self.used.load(Ordering::Acquire)
    }

    pub fn remaining(&self) -> i64 {
        (MAX_TOTAL_BODY_BYTES - self.used()).max(0)
    }
}

impl Default for BodyBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// A simple per-run counter that refuses to exceed its cap.
pub struct Cap {
    limit: u64,
    taken: AtomicU64,
}

impl Cap {
    pub fn new(limit: u64) -> Self {
        Self {
            limit,
            taken: AtomicU64::new(0),
        }
    }

    /// Take one unit, or `false` when the cap is reached.
    pub fn take(&self) -> bool {
        self.taken
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                if current < self.limit {
                    Some(current + 1)
                } else {
                    None
                }
            })
            .is_ok()
    }

    pub fn taken(&self) -> u64 {
        self.taken.load(Ordering::Acquire)
    }

    pub fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.taken())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_response_claim_is_one_mebibyte() {
        let budget = BodyBudget::new();
        assert_eq!(budget.reserve(), Some(RESERVE_BYTES));
        assert_eq!(budget.used(), RESERVE_BYTES);
    }

    #[test]
    fn unused_claim_is_refunded_so_small_pages_do_not_exhaust_the_budget() {
        let budget = BodyBudget::new();
        let claim = budget.reserve().expect("claim");
        budget.refund(claim - 4096); // body used 4 KiB
        assert_eq!(budget.used(), 4096);
    }

    #[test]
    fn the_aggregate_budget_refuses_rather_than_overshooting() {
        let budget = BodyBudget::new();
        let mut claims = 0;
        while budget.reserve().is_some() {
            claims += 1;
            assert!(claims <= MAX_TOTAL_BODY_BYTES / RESERVE_BYTES);
        }
        assert_eq!(
            budget.used(),
            MAX_TOTAL_BODY_BYTES - MAX_TOTAL_BODY_BYTES % RESERVE_BYTES
        );
        assert_eq!(budget.remaining(), 0);
    }

    #[test]
    fn a_cap_stops_at_its_limit() {
        let cap = Cap::new(3);
        assert!(cap.take());
        assert!(cap.take());
        assert!(cap.take());
        assert!(!cap.take(), "the fourth take is refused");
        assert_eq!(cap.taken(), 3);
        assert_eq!(cap.remaining(), 0);
    }

    #[test]
    fn concurrent_claims_never_exceed_the_budget() {
        use std::sync::Arc;
        let budget = Arc::new(BodyBudget::new());
        let mut handles = Vec::new();
        for _ in 0..8 {
            let budget = Arc::clone(&budget);
            handles.push(std::thread::spawn(move || {
                let mut claimed = 0;
                while budget.reserve().is_some() {
                    claimed += 1;
                }
                claimed
            }));
        }
        let total: i64 = handles
            .into_iter()
            .map(|handle| handle.join().expect("join"))
            .sum::<i64>();
        assert_eq!(total, MAX_TOTAL_BODY_BYTES / RESERVE_BYTES);
        assert!(budget.used() <= MAX_TOTAL_BODY_BYTES);
    }
}
