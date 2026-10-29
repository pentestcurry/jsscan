//! The per-stage HTTP client profiles.
//!
//! Read from `internal/crawl/crawl.go`, `internal/live/live.go`,
//! `internal/evidence/archived.go` and `internal/platform/runner.go`. There is no HTTP
//! dependency here on purpose: the profiles are data, so the hyper implementation that
//! lands later has one place to look and the differences between stages are reviewable
//! without reading four constructors.
//!
//! **The stages deliberately do not share a profile**, and the differences are
//! behavioural, not stylistic:
//!
//! - **Only the crawl offers HTTP/2.** It is the stage whose TLS fingerprint a WAF
//!   sees most often; the others offer HTTP/1.1 only. A single shared client would make
//!   the same host see two fingerprints collapse into one and change what the target
//!   logs.
//! - **No stage reuses connections** on target traffic: one TCP+TLS handshake per
//!   request is the cost of not looking like a browser session.
//! - **No stage negotiates compression.** A transparent gzip decode changes the bytes
//!   the body hash is taken over, and that hash decides whether a URL is re-crawled.
//! - **The evidence stage verifies certificates**; every other stage does not, because
//!   an expired or self-signed certificate is a finding, not a reason to stop.

use std::time::Duration;

/// Which stage is making the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Crawl,
    Live,
    Evidence,
    Signals,
    /// The opt-in active secret verification. It talks to providers, not targets, so it
    /// verifies certificates and never follows a redirect: a webhook URL is the
    /// credential, and a redirect would move the probe to a host nobody allowlisted.
    Verify,
}

/// How a stage redirects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Redirects {
    /// `None` means "do not follow".
    pub max: Option<u8>,
    /// Only follow when the redirect stays on the same host.
    pub same_host_only: bool,
}

/// The transport configuration a stage uses.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientProfile {
    pub stage: Stage,
    /// Offer `h2` in ALPN. Only the crawl does.
    pub offer_http2: bool,
    /// Never reuse a connection.
    pub disable_keep_alives: bool,
    /// Never add `Accept-Encoding` and never decode.
    pub disable_compression: bool,
    /// Accept any certificate.
    pub insecure_skip_verify: bool,
    /// TLS floor, when the stage sets one.
    pub min_tls: Option<u16>,
    pub connect_timeout: Duration,
    pub tls_handshake_timeout: Duration,
    pub response_header_timeout: Option<Duration>,
    pub redirects: Redirects,
    /// Kept for the crawl, where it is inert because keep-alives are off.
    pub max_idle_conns: usize,
    /// The user agent this stage sends.
    pub user_agent: &'static str,
}

/// The scanner's own agent, used where the stage does not impersonate a browser.
pub const SCANNER_UA: &str = "jsscan/1.0";
/// The archive fetcher names itself separately, because it talks to public archives.
pub const ARCHIVE_UA: &str = "jsscan-archive/1.0 (authorized security assessment)";

/// The profile for a stage.
pub fn profile(stage: Stage, concurrency: usize) -> ClientProfile {
    match stage {
        Stage::Crawl => ClientProfile {
            stage,
            // The one stage that offers h2.
            offer_http2: true,
            disable_keep_alives: true,
            disable_compression: true,
            insecure_skip_verify: true,
            // No floor: the crawl accepts what the target offers, including TLS 1.0.
            min_tls: None,
            connect_timeout: Duration::from_secs(3),
            tls_handshake_timeout: Duration::from_secs(5),
            response_header_timeout: None,
            redirects: Redirects {
                max: Some(5),
                same_host_only: true,
            },
            max_idle_conns: concurrency,
            user_agent: SCANNER_UA,
        },
        Stage::Live => ClientProfile {
            stage,
            offer_http2: false,
            disable_keep_alives: true,
            disable_compression: true,
            insecure_skip_verify: true,
            min_tls: Some(0x0303), // TLS 1.2
            connect_timeout: Duration::from_secs(3),
            tls_handshake_timeout: Duration::from_secs(5),
            response_header_timeout: Some(Duration::from_secs(5)),
            redirects: Redirects {
                max: None,
                same_host_only: false,
            },
            max_idle_conns: 0,
            user_agent: SCANNER_UA,
        },
        Stage::Evidence => ClientProfile {
            stage,
            offer_http2: false,
            disable_keep_alives: false,
            disable_compression: false,
            // Certificates are verified: this stage talks to archives, not targets.
            insecure_skip_verify: false,
            min_tls: None,
            connect_timeout: Duration::from_secs(10),
            tls_handshake_timeout: Duration::from_secs(10),
            response_header_timeout: Some(Duration::from_secs(20)),
            redirects: Redirects {
                max: None,
                same_host_only: false,
            },
            max_idle_conns: 0,
            user_agent: ARCHIVE_UA,
        },
        Stage::Signals => ClientProfile {
            stage,
            offer_http2: false,
            disable_keep_alives: true,
            disable_compression: true,
            insecure_skip_verify: true,
            min_tls: Some(0x0303),
            connect_timeout: Duration::from_secs(3),
            tls_handshake_timeout: Duration::from_secs(5),
            response_header_timeout: Some(Duration::from_secs(8)),
            redirects: Redirects {
                max: None,
                same_host_only: false,
            },
            max_idle_conns: 0,
            user_agent: SCANNER_UA,
        },
        Stage::Verify => ClientProfile {
            stage,
            offer_http2: false,
            disable_keep_alives: true,
            disable_compression: true,
            // A provider's certificate is real; verification is not a target.
            insecure_skip_verify: false,
            min_tls: Some(0x0303),
            // Go's verifier gives each probe five seconds.
            connect_timeout: Duration::from_secs(5),
            tls_handshake_timeout: Duration::from_secs(5),
            response_header_timeout: Some(Duration::from_secs(5)),
            redirects: Redirects {
                max: None,
                same_host_only: false,
            },
            max_idle_conns: 0,
            user_agent: SCANNER_UA,
        },
    }
}

/// The headers a target-facing request must carry, described so the hyper
/// implementation can be checked against it rather than against a memory of the Go code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestShape {
    pub accept_encoding: Option<&'static str>,
    pub connection: Option<&'static str>,
    pub accept_language: &'static str,
}

/// The shape every target-facing request takes.
///
/// `Accept-Encoding` is absent because compression is disabled: Go will not add it and
/// will not decode, and a client that negotiates gzip changes the bytes the body hash
/// covers.
pub fn request_shape(profile: &ClientProfile) -> RequestShape {
    RequestShape {
        accept_encoding: None,
        connection: if profile.disable_keep_alives {
            Some("close")
        } else {
            None
        },
        accept_language: "en-US,en;q=0.9",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_crawl_offers_http2() {
        assert!(profile(Stage::Crawl, 20).offer_http2);
        for stage in [Stage::Live, Stage::Evidence, Stage::Signals] {
            assert!(
                !profile(stage, 20).offer_http2,
                "{stage:?} must offer h1 only"
            );
        }
    }

    #[test]
    fn target_stages_never_reuse_connections_and_never_compress() {
        for stage in [Stage::Crawl, Stage::Live, Stage::Signals] {
            let profile = profile(stage, 20);
            assert!(profile.disable_keep_alives, "{stage:?}");
            assert!(profile.disable_compression, "{stage:?}");
        }
    }

    #[test]
    fn only_the_evidence_stage_verifies_certificates() {
        assert!(!profile(Stage::Evidence, 20).insecure_skip_verify);
        for stage in [Stage::Crawl, Stage::Live, Stage::Signals] {
            assert!(profile(stage, 20).insecure_skip_verify, "{stage:?}");
        }
    }

    #[test]
    fn the_crawl_follows_five_same_host_redirects_and_the_probes_do_not() {
        let crawl = profile(Stage::Crawl, 20).redirects;
        assert_eq!(crawl.max, Some(5));
        assert!(crawl.same_host_only);

        for stage in [Stage::Live, Stage::Evidence, Stage::Signals] {
            assert_eq!(profile(stage, 20).redirects.max, None, "{stage:?}");
        }
    }

    #[test]
    fn the_request_shape_closes_the_connection_and_never_asks_for_gzip() {
        let shape = request_shape(&profile(Stage::Crawl, 20));
        assert_eq!(shape.accept_encoding, None);
        assert_eq!(shape.connection, Some("close"));

        let archive = request_shape(&profile(Stage::Evidence, 20));
        assert_eq!(
            archive.connection, None,
            "the archive stage pools connections"
        );
    }

    #[test]
    fn idle_connections_track_the_crawl_concurrency() {
        assert_eq!(profile(Stage::Crawl, 20).max_idle_conns, 20);
        assert_eq!(profile(Stage::Crawl, 4).max_idle_conns, 4);
    }
}
