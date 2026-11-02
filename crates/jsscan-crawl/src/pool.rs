//! Reusing one connection per host across sequential requests.
//!
//! The crawl is sequential, so "pool" here means something narrower than a general
//! connection pool: one live entry per host, used by the next request to that host, and
//! replaced when it dies. That is enough to pay the TLS handshake once per host instead
//! of once per page — which the live measurement says is most of the remaining p95.
//!
//! Kept generic and free of sockets so the *reuse rule* can be tested without a
//! network: a factory counts how many times it was called, and the assertions are about
//! that count. What a pooled entry actually is — a `TcpStream`, a `StreamOwned`, a test
//! double — is the caller's business.
//!
//! **One rule that is not an optimisation:** an entry is keyed by host *and* scheme,
//! because `http://host` and `https://host` are different connections and reusing one
//! for the other would send plaintext to a TLS port or vice versa.

use std::collections::HashMap;

/// One live connection per key.
#[derive(Debug, Default)]
pub struct Pool<T> {
    entries: HashMap<String, T>,
    opens: usize,
    reuses: usize,
}

impl<T> Pool<T> {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            opens: 0,
            reuses: 0,
        }
    }

    /// The key a connection is filed under.
    pub fn key(scheme: &str, host: &str) -> String {
        format!("{scheme}://{host}")
    }

    /// Borrow the pooled entry for `key`, opening one if there is none.
    ///
    /// `open` runs only on a miss, so the count of calls *is* the count of connections.
    #[allow(clippy::expect_used)]
    pub fn get_or_open<E>(
        &mut self,
        key: &str,
        open: impl FnOnce() -> Result<T, E>,
    ) -> Result<&mut T, E> {
        if !self.entries.contains_key(key) {
            let entry = open()?;
            self.opens += 1;
            self.entries.insert(key.to_string(), entry);
        } else {
            self.reuses += 1;
        }
        Ok(self.entries.get_mut(key).expect("just inserted"))
    }

    /// Forget an entry — a connection that failed mid-request must not be reused.
    pub fn discard(&mut self, key: &str) {
        self.entries.remove(key);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Connections opened, for tests and for the timing report.
    pub fn opens(&self) -> usize {
        self.opens
    }

    /// Times a pooled entry was handed out again.
    pub fn reuses(&self) -> usize {
        self.reuses
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_requests_to_one_host_open_one_connection() {
        let mut pool: Pool<usize> = Pool::new();
        let mut next = 0;

        pool.get_or_open("https://a.test", || {
            next += 1;
            Ok::<_, ()>(next)
        })
        .expect("open");
        pool.get_or_open("https://a.test", || {
            next += 1;
            Ok::<_, ()>(next)
        })
        .expect("reuse");

        assert_eq!(pool.opens(), 1, "the second request reuses the connection");
        assert_eq!(pool.reuses(), 1);
    }

    #[test]
    fn a_second_host_opens_its_own() {
        let mut pool: Pool<usize> = Pool::new();
        let mut next = 0;
        for key in ["https://a.test", "https://b.test"] {
            pool.get_or_open(key, || {
                next += 1;
                Ok::<_, ()>(next)
            })
            .expect("open");
        }
        assert_eq!(pool.opens(), 2);
        assert_eq!(pool.len(), 2);
    }

    #[test]
    fn http_and_https_are_different_connections() {
        let mut pool: Pool<usize> = Pool::new();
        pool.get_or_open(&Pool::<usize>::key("http", "a.test"), || Ok::<_, ()>(1))
            .expect("plain");
        pool.get_or_open(&Pool::<usize>::key("https", "a.test"), || Ok::<_, ()>(2))
            .expect("tls");

        assert_eq!(pool.opens(), 2, "a plaintext socket is not a TLS session");
    }

    #[test]
    fn a_discarded_entry_is_reopened() {
        let mut pool: Pool<usize> = Pool::new();
        pool.get_or_open("https://a.test", || Ok::<_, ()>(1))
            .expect("open");
        pool.discard("https://a.test");
        pool.get_or_open("https://a.test", || Ok::<_, ()>(2))
            .expect("reopen");

        assert_eq!(pool.opens(), 2, "a failed connection must not be reused");
        assert_eq!(pool.reuses(), 0);
    }

    #[test]
    fn an_open_failure_is_not_cached() {
        let mut pool: Pool<usize> = Pool::new();
        let failed = pool
            .get_or_open("https://a.test", || Err::<usize, _>("refused"))
            .is_err();
        assert!(failed);
        assert!(pool.is_empty(), "nothing is pooled when the open failed");
        assert_eq!(pool.opens(), 0);
    }
}
