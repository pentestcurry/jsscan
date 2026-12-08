//! Per-host pacing around a fetch, ported from the Go dispatcher's throttle.
//!
//! The rate starts at one request per `PerHostDelay` (100 ms in Go) and only ever
//! falls: a `429` is an instruction, a first `403` after a `200` is the shape of a WAF
//! engaging, and a recognised edge vendor means the host throttles from the outset.
//! The floor is one request every five seconds.
//!
//! Waiting is skipped for a sub-millisecond delay (what tests use), because the
//! limiter's own refill tick would impose a delay nobody asked for; penalties are
//! still recorded in that case. `Pacer` is shared by the crawl's workers, so every
//! lock is short and poisoning is recovered rather than propagated.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::Duration;

use jsscan_net::ratelimit::MultiLimiter;

/// Go's `defaultPerHostDelay`.
pub const DEFAULT_PER_HOST_DELAY: Duration = Duration::from_millis(100);

/// A `Retry-After` longer than this is clamped: a hostile or broken header must
/// not park a host for the rest of the run.
const MAX_RETRY_AFTER_SECS: f64 = 10.0;

#[derive(Default)]
struct State {
    saw_ok: HashSet<String>,
    first_block: HashSet<String>,
    requests_seen: HashMap<String, u64>,
    waf_halved: HashSet<String>,
}

/// A first `403` after a `200`, worth reporting as a WAF-style block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedHost {
    pub host: String,
    pub url: String,
    pub after_requests: u64,
}

/// One shared pacer for a crawl's workers.
pub struct Pacer {
    pacing: bool,
    limiter: MultiLimiter,
    state: Mutex<State>,
}

impl Pacer {
    pub fn new(per_host_delay: Duration) -> Self {
        let seconds = per_host_delay.as_secs_f64();
        let rate = if seconds > 0.0 { 1.0 / seconds } else { 10.0 };
        Self {
            pacing: per_host_delay > Duration::from_millis(1),
            limiter: MultiLimiter::new(rate, 1.0),
            state: Mutex::new(State::default()),
        }
    }

    /// Block until `host` may be asked again, in arrival order.
    pub fn wait(&self, host: &str) {
        if !self.pacing || host.is_empty() {
            return;
        }
        self.limiter.get(host).wait();
    }

    /// React to one response. Returns a report only for the first `403` that
    /// followed a `200` on the host. `waf` says a recognised edge vendor was
    /// fingerprinted in the response headers.
    pub fn note_response(
        &self,
        host: &str,
        url: &str,
        status: u16,
        retry_after: Option<f64>,
        waf: bool,
    ) -> Option<BlockedHost> {
        if host.is_empty() {
            return None;
        }
        let (requests, blocked_now) = {
            let mut state = lock(&self.state);
            let requests = state.requests_seen.entry(host.to_string()).or_insert(0);
            *requests += 1;
            let requests = *requests;
            if status == 200 {
                state.saw_ok.insert(host.to_string());
            }
            let blocked_now = status == 403
                && state.saw_ok.contains(host)
                && state.first_block.insert(host.to_string());
            (requests, blocked_now)
        };

        if status == 429 {
            self.limiter.penalize(host, retry_after);
        } else if blocked_now {
            self.limiter.penalize(host, None);
        }

        if waf {
            let already = {
                let mut state = lock(&self.state);
                !state.waf_halved.insert(host.to_string())
            };
            if !already {
                self.limiter.penalize(host, None);
            }
        }

        blocked_now.then(|| BlockedHost {
            host: host.to_string(),
            url: url.to_string(),
            after_requests: requests,
        })
    }

    /// The current rate for a host (diagnostics and tests).
    pub fn rate(&self, host: &str) -> f64 {
        self.limiter.get(host).rate()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// `Retry-After` as seconds. Only the delta-seconds form counts; an HTTP date is
/// ignored, so a clock disagreement cannot become an unbounded wait.
pub fn retry_after(value: Option<&str>) -> Option<f64> {
    let seconds: f64 = value?.trim().parse().ok()?;
    if seconds > 0.0 {
        Some(seconds.min(MAX_RETRY_AFTER_SECS))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sub_millisecond_delay_skips_waiting() {
        let pacer = Pacer::new(Duration::from_nanos(1));
        assert!(!pacer.pacing);
        pacer.wait("a.test");
    }

    #[test]
    fn retry_after_reads_delta_seconds_only_and_caps() {
        assert_eq!(retry_after(Some("2")), Some(2.0));
        assert_eq!(retry_after(Some(" 120 ")), Some(MAX_RETRY_AFTER_SECS));
        assert_eq!(retry_after(Some("0")), None);
        assert_eq!(retry_after(Some("Wed, 21 Oct 2015 07:28:00 GMT")), None);
        assert_eq!(retry_after(None), None);
    }

    #[test]
    fn a_429_lowers_the_rate() {
        let pacer = Pacer::new(DEFAULT_PER_HOST_DELAY);
        pacer.limiter.get("a.test");
        assert!((pacer.rate("a.test") - 10.0).abs() < 0.001);
        pacer.note_response("a.test", "https://a.test/x", 429, Some(2.0), false);
        assert!((pacer.rate("a.test") - 0.5).abs() < 0.001);
    }

    #[test]
    fn a_403_only_counts_after_a_200_and_only_once() {
        let pacer = Pacer::new(DEFAULT_PER_HOST_DELAY);
        pacer.limiter.get("a.test");
        assert_eq!(
            pacer.note_response("a.test", "https://a.test/x", 403, None, false),
            None,
            "a wall on the first request is not a WAF engaging"
        );
        pacer.note_response("a.test", "https://a.test/x", 200, None, false);
        let blocked = pacer
            .note_response("a.test", "https://a.test/y", 403, None, false)
            .expect("a 403 after a 200 is reported");
        assert_eq!(blocked.after_requests, 3);
        assert!((pacer.rate("a.test") - 5.0).abs() < 0.001);
        assert_eq!(
            pacer.note_response("a.test", "https://a.test/z", 403, None, false),
            None,
            "the second 403 is not a second reaction"
        );
    }

    #[test]
    fn a_fingerprinted_waf_halves_the_rate_once() {
        let pacer = Pacer::new(DEFAULT_PER_HOST_DELAY);
        pacer.limiter.get("a.test");
        pacer.note_response("a.test", "https://a.test/", 200, None, true);
        assert!((pacer.rate("a.test") - 5.0).abs() < 0.001);
        pacer.note_response("a.test", "https://a.test/", 200, None, true);
        assert!((pacer.rate("a.test") - 5.0).abs() < 0.001, "only the first vendor hit halves");
    }
}
