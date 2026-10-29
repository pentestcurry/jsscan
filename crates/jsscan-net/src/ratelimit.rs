//! Per-host pacing: a token bucket with a penalty floor.
//!
//! Ported from `internal/ratelimit`. The shape is a bucket refilled from elapsed
//! wall time, not from a per-request deadline: a slow request must not bank tokens
//! it never spent, and a 429 must be able to lower the rate immediately.
//!
//! Three details are load-bearing and easy to lose in a rewrite:
//!
//! - **`burst` defaults to 1 in the crawl**, so the bucket is a metronome rather
//!   than a burst allowance.
//! - **`penalize` only ever lowers.** A `Retry-After` sets `1/seconds`, clamped at
//!   [`MIN_REFILL_RATE`], and only if that is below the current rate; otherwise the
//!   rate halves. Nothing here can raise a rate back up — that is the point.
//! - **Waiters are FIFO.** A parked request resumes in the order it arrived, so a
//!   hot host cannot starve the request that has been waiting longest.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// One request every five seconds is the slowest a host is ever paced.
pub const MIN_REFILL_RATE: f64 = 0.2;
/// How often a parked waiter wakes to recompute its sleep.
const TICK: Duration = Duration::from_millis(100);

struct Bucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last_refill: Instant,
    next_ticket: u64,
    serving: u64,
}

impl Bucket {
    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        self.last_refill = now;
    }
}

pub struct Limiter {
    bucket: Mutex<Bucket>,
    wake: Condvar,
}

impl Limiter {
    pub fn new(rate: f64, burst: f64) -> Self {
        let rate = if rate <= 0.0 { 1.0 } else { rate };
        let burst = if burst <= 0.0 { 1.0 } else { burst };
        Self {
            bucket: Mutex::new(Bucket {
                rate,
                burst,
                tokens: burst,
                last_refill: Instant::now(),
                next_ticket: 0,
                serving: 0,
            }),
            wake: Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Bucket> {
        self.bucket
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn rate(&self) -> f64 {
        let mut bucket = self.lock();
        bucket.refill();
        bucket.rate
    }

    /// Raising the rate is allowed here (an operator overriding the floor); the
    /// penalty path is the one that cannot raise.
    pub fn set_rate(&self, rate: f64) {
        let mut bucket = self.lock();
        bucket.refill();
        bucket.rate = if rate <= 0.0 { 1.0 } else { rate };
    }

    pub fn set_burst(&self, burst: f64) {
        let mut bucket = self.lock();
        bucket.refill();
        bucket.burst = if burst <= 0.0 { 1.0 } else { burst };
        bucket.tokens = bucket.tokens.min(bucket.burst);
    }

    /// Take a token if one is available, without waiting.
    pub fn allow(&self) -> bool {
        let mut bucket = self.lock();
        bucket.refill();
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Block until a token is available, in arrival order.
    pub fn wait(&self) {
        let ticket = {
            let mut bucket = self.lock();
            let ticket = bucket.next_ticket;
            bucket.next_ticket += 1;
            ticket
        };

        let mut bucket = self.lock();
        loop {
            bucket.refill();
            if bucket.serving == ticket && bucket.tokens >= 1.0 {
                bucket.tokens -= 1.0;
                bucket.serving += 1;
                self.wake.notify_all();
                return;
            }
            let sleep = if bucket.tokens >= 1.0 {
                TICK
            } else {
                let seconds = (1.0 - bucket.tokens) / bucket.rate;
                TICK.min(Duration::from_secs_f64(seconds.max(0.001)))
            };
            let (guard, _) = self
                .wake
                .wait_timeout(bucket, sleep)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            bucket = guard;
        }
    }

    /// Lower this host's rate after a 429, a first 403-after-200, or a WAF fingerprint.
    ///
    /// A `Retry-After` sets the rate from the header; without one the rate halves.
    /// Either way the floor applies and the bucket is capped at one token, so a
    /// penalty is felt immediately rather than after the burst drains.
    pub fn penalize(&self, retry_after_seconds: Option<f64>) {
        let mut bucket = self.lock();
        bucket.refill();
        match retry_after_seconds {
            Some(seconds) if seconds > 0.0 => {
                let proposed = (1.0 / seconds).max(MIN_REFILL_RATE);
                if proposed < bucket.rate {
                    bucket.rate = proposed;
                }
            }
            _ => {
                bucket.rate = (bucket.rate / 2.0).max(MIN_REFILL_RATE);
            }
        }
        bucket.tokens = bucket.tokens.min(1.0);
    }
}

/// One limiter per key, created on first use.
pub struct MultiLimiter {
    rate: f64,
    burst: f64,
    limiters: Mutex<HashMap<String, Arc<Limiter>>>,
}

impl MultiLimiter {
    pub fn new(rate: f64, burst: f64) -> Self {
        Self {
            rate,
            burst,
            limiters: Mutex::new(HashMap::new()),
        }
    }

    /// The limiter for `key`, created on first use. The returned handle is shared:
    /// two callers asking for the same host must pace each other.
    pub fn get(&self, key: &str) -> Arc<Limiter> {
        let mut limiters = self
            .limiters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = limiters.get(key) {
            return Arc::clone(existing);
        }
        let limiter = Arc::new(Limiter::new(self.rate, self.burst));
        limiters.insert(key.to_string(), Arc::clone(&limiter));
        limiter
    }

    /// Penalise a key, if it has a limiter. An unknown key is a no-op: a 429 from a
    /// host this crawl never paced must not create bookkeeping for it.
    pub fn penalize(&self, key: &str, retry_after_seconds: Option<f64>) {
        let limiter = {
            let limiters = self
                .limiters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            limiters.get(key).map(Arc::clone)
        };
        if let Some(limiter) = limiter {
            limiter.penalize(retry_after_seconds);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_bucket_allows_one_request_per_token() {
        let limiter = Limiter::new(10.0, 2.0);
        assert!(limiter.allow());
        assert!(limiter.allow());
        assert!(!limiter.allow(), "a burst of two cannot yield three");
    }

    #[test]
    fn tokens_refill_from_elapsed_time() {
        let limiter = Limiter::new(10.0, 1.0);
        assert!(limiter.allow());
        assert!(!limiter.allow());
        std::thread::sleep(Duration::from_millis(150));
        assert!(limiter.allow(), "150 ms at 10 rps is more than one token");
    }

    #[test]
    fn a_penalty_halves_the_rate_and_never_goes_below_the_floor() {
        let limiter = Limiter::new(4.0, 1.0);
        limiter.penalize(None);
        assert!((limiter.rate() - 2.0).abs() < 0.001);
        for _ in 0..10 {
            limiter.penalize(None);
        }
        assert!((limiter.rate() - MIN_REFILL_RATE).abs() < 0.001);
    }

    #[test]
    fn a_retry_after_only_lowers_the_rate() {
        let limiter = Limiter::new(1.0, 1.0);
        // 2 seconds would be 0.5 rps — lower, so it applies.
        limiter.penalize(Some(2.0));
        assert!((limiter.rate() - 0.5).abs() < 0.001);
        // 0.1 seconds would be 10 rps — higher, so it must not raise the rate.
        limiter.penalize(Some(0.1));
        assert!((limiter.rate() - 0.5).abs() < 0.001);
    }

    #[test]
    fn multi_limiter_shares_one_bucket_per_key() {
        let multi = MultiLimiter::new(10.0, 1.0);
        let a = multi.get("a.test");
        let b = multi.get("a.test");
        assert!(a.allow());
        assert!(!b.allow(), "two handles for one host must pace each other");
        // A different host is untouched.
        assert!(multi.get("b.test").allow());
    }

    #[test]
    fn penalising_an_unknown_key_is_a_noop() {
        let multi = MultiLimiter::new(10.0, 1.0);
        multi.penalize("never-seen.test", None);
        assert!(multi.get("never-seen.test").allow());
    }
}
