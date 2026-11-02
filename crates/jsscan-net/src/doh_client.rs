//! The DoH client, over an injected transport.
//!
//! `jsscan-net` carries no HTTP dependency on purpose (the decision is recorded in
//! `docs/RUST_PORT.md`): the fetch is a trait, so the crawl supplies its hyper client
//! and tests supply canned bytes.
//!
//! The client's job is small and its limits are the point:
//!
//! - **4 KiB body cap.** A DNS answer that large is not an answer.
//! - **Under 12 bytes is not a message.** Rejecting early keeps a truncated reply from
//!   being read as `NOERROR` with no answers — which would claim a name exists.
//! - **A non-200 is a failure, not an absence.** The quorum rule then decides what the
//!   endpoints collectively proved.

use crate::dns::build_query;
use crate::dns_answer::{https_has_ech, parse_answers, DnsAnswer};
use crate::doh::{quorum, EndpointResult, Existence};

/// The largest DoH body worth reading.
pub const MAX_BODY_BYTES: usize = 4096;

/// A minimal HTTP GET, supplied by whoever already owns an HTTP client.
pub trait DohTransport {
    /// Fetch `endpoint` with the given DNS query bytes.
    ///
    /// Returns the status code and body, or an error for a transport failure —
    /// the distinction matters, because a failure must not read as "no record".
    fn get(&self, endpoint: &str, query: &[u8]) -> Result<(u16, Vec<u8>), String>;
}

pub struct DohClient<'a> {
    transport: &'a dyn DohTransport,
    endpoints: Vec<String>,
}

impl<'a> DohClient<'a> {
    pub fn new(transport: &'a dyn DohTransport, endpoints: Vec<String>) -> Self {
        Self {
            transport,
            endpoints,
        }
    }

    /// Ask one endpoint. `None` means "no usable answer from this endpoint".
    /// `Some` carries the raw message and its RCODE — the raw bytes stay available
    /// because owner names and compressed rdata parse only against the whole reply.
    fn ask(&self, endpoint: &str, name: &str, qtype: u16) -> Option<(Vec<u8>, u8)> {
        let query = build_query(name, qtype);
        let (status, body) = self.transport.get(endpoint, &query).ok()?;
        if status != 200 {
            return None;
        }
        if body.len() > MAX_BODY_BYTES || body.len() < 12 {
            return None;
        }
        let (_, rcode) = parse_answers(&body).ok()?;
        Some((body, rcode))
    }

    /// Ask every endpoint and report both the answers and what they collectively
    /// proved. The answers come from the first endpoint that answered.
    pub fn query(&self, name: &str, qtype: u16) -> (Vec<DnsAnswer>, Existence) {
        let mut results = Vec::with_capacity(self.endpoints.len());
        let mut answers = Vec::new();

        for endpoint in &self.endpoints {
            match self.ask(endpoint, name, qtype) {
                Some((body, rcode)) => {
                    results.push(EndpointResult::answered(rcode));
                    if answers.is_empty() {
                        if let Ok((endpoint_answers, _)) = parse_answers(&body) {
                            answers = endpoint_answers;
                        }
                    }
                }
                None => results.push(EndpointResult::failed()),
            }
        }

        (answers, quorum(&results))
    }

    /// Ask every endpoint for one record type and return the first usable answer
    /// message with what the endpoints collectively proved.
    ///
    /// The message is returned raw on purpose: owner names and compressed rdata
    /// (`parse_named_records`) resolve only against the whole reply, so the caller
    /// parses rather than this client copying fragments out of context.
    pub fn query_message(&self, name: &str, qtype: u16) -> (Option<Vec<u8>>, Existence) {
        let mut results = Vec::with_capacity(self.endpoints.len());
        let mut message = None;

        for endpoint in &self.endpoints {
            match self.ask(endpoint, name, qtype) {
                Some((body, rcode)) => {
                    results.push(EndpointResult::answered(rcode));
                    if message.is_none() {
                        message = Some(body);
                    }
                }
                None => results.push(EndpointResult::failed()),
            }
        }

        (message, quorum(&results))
    }

    /// Does the host publish an ECH config?
    ///
    /// `Ok(false)` means the record was read and carries no `ech` param, or the name
    /// does not exist. `Err` means the question could not be answered — never
    /// conflated with "ECH is off".
    pub fn ech_advertised(&self, name: &str) -> Result<bool, String> {
        let (answers, existence) = self.query(name, crate::dns::TYPE_HTTPS);
        match existence {
            Existence::NxDomain => Ok(false),
            Existence::Exists => Ok(answers
                .iter()
                .any(|a| a.typ == 65 && https_has_ech(&a.rdata))),
            Existence::Unknown => Err(format!("no DoH endpoint answered for {name}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Replies = std::cell::RefCell<std::collections::VecDeque<Result<(u16, Vec<u8>), String>>>;

    struct Fake {
        // Consumed in order: endpoints are asked one after another, so the queue is
        // the endpoint sequence. A shared slice would hand every endpoint the same
        // reply — which is exactly the bug the first version of this fake hid.
        replies: Replies,
    }

    impl Fake {
        fn new(replies: Vec<Result<(u16, Vec<u8>), String>>) -> Self {
            Self {
                replies: std::cell::RefCell::new(replies.into_iter().collect()),
            }
        }
    }

    impl DohTransport for Fake {
        fn get(&self, _endpoint: &str, _query: &[u8]) -> Result<(u16, Vec<u8>), String> {
            self.replies
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| Err("no reply queued".to_string()))
        }
    }

    fn header(rcode: u8, qd: u16, an: u16) -> Vec<u8> {
        let mut out = vec![0u8; 12];
        out[2] = 0x81;
        out[3] = 0x80 | (rcode & 0x0f);
        out[4..6].copy_from_slice(&qd.to_be_bytes());
        out[6..8].copy_from_slice(&an.to_be_bytes());
        out
    }

    /// A reply with one HTTPS answer whose RDATA carries SvcParamKey 5.
    fn noerror_with_ech() -> Vec<u8> {
        let mut msg = header(0, 0, 1);
        // Answer name: root (single zero), type 65, class 1, ttl 0, rdlength, rdata.
        msg.push(0);
        msg.extend_from_slice(&65u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&0u32.to_be_bytes());
        let rdata = [0u8, 0, 0, 0, 5, 0, 2, 0xaa, 0xbb];
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.extend_from_slice(&rdata);
        msg
    }

    #[test]
    fn an_ech_answer_is_read_from_the_first_endpoint() {
        let fake = Fake::new(vec![Ok((200, noerror_with_ech()))]);
        let client = DohClient::new(&fake, vec!["https://a.test/q".to_string()]);
        assert_eq!(client.ech_advertised("example.com"), Ok(true));
    }

    #[test]
    fn nxdomain_from_every_endpoint_is_absence() {
        let fake = Fake::new(vec![Ok((200, header(3, 0, 0))), Ok((200, header(3, 0, 0)))]);
        let client = DohClient::new(
            &fake,
            vec![
                "https://a.test/q".to_string(),
                "https://b.test/q".to_string(),
            ],
        );
        assert_eq!(client.ech_advertised("gone.test"), Ok(false));
    }

    #[test]
    fn one_failing_endpoint_turns_absence_into_an_error() {
        let fake = Fake::new(vec![Ok((200, header(3, 0, 0))), Err("timeout".to_string())]);
        let client = DohClient::new(
            &fake,
            vec![
                "https://a.test/q".to_string(),
                "https://b.test/q".to_string(),
            ],
        );
        assert!(
            client.ech_advertised("gone.test").is_err(),
            "an unanswerable endpoint must not be reported as 'ECH is off'"
        );
    }

    #[test]
    fn an_oversized_body_is_rejected_before_parsing() {
        let fake = Fake::new(vec![Ok((200, vec![0u8; MAX_BODY_BYTES + 1]))]);
        let client = DohClient::new(&fake, vec!["https://a.test/q".to_string()]);
        let (answers, existence) = client.query("example.com", crate::dns::TYPE_HTTPS);
        assert!(answers.is_empty());
        assert_eq!(existence, Existence::Unknown);
    }

    #[test]
    fn a_short_body_is_not_a_message() {
        let fake = Fake::new(vec![Ok((200, vec![0u8; 8]))]);
        let client = DohClient::new(&fake, vec!["https://a.test/q".to_string()]);
        let (_, existence) = client.query("example.com", crate::dns::TYPE_HTTPS);
        assert_eq!(existence, Existence::Unknown, "8 bytes cannot be a header");
    }

    #[test]
    fn query_message_returns_the_raw_reply_with_the_quorum_verdict() {
        let fake = Fake::new(vec![Ok((200, header(3, 0, 0))), Ok((200, header(3, 0, 0)))]);
        let client = DohClient::new(
            &fake,
            vec![
                "https://a.test/q".to_string(),
                "https://b.test/q".to_string(),
            ],
        );
        let (message, existence) = client.query_message("gone.test", crate::dns::TYPE_A);
        assert_eq!(existence, Existence::NxDomain);
        assert!(message.is_some(), "a confirmed answer carries its bytes");

        let failing = Fake::new(vec![Err("timeout".to_string()), Err("reset".to_string())]);
        let client = DohClient::new(
            &failing,
            vec![
                "https://a.test/q".to_string(),
                "https://b.test/q".to_string(),
            ],
        );
        let (message, existence) = client.query_message("gone.test", crate::dns::TYPE_A);
        assert_eq!(existence, Existence::Unknown);
        assert!(message.is_none(), "no endpoint answered, so no message");
    }
}
