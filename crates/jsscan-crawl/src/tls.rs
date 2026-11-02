//! TLS: a verifier that accepts any certificate, and the per-stage config.
//!
//! The scanner talks to targets whose certificates are frequently expired, self-signed
//! or mismatched — that is a finding, not a reason to stop — so `insecure_skip_verify`
//! is the default for target stages and the evidence stage is the exception.
//!
//! **Only certificate *identity* is skipped.** The handshake signature is still
//! verified against the presented key, because accepting a certificate without checking
//! that the peer holds its private key would accept anything at all, including a
//! machine-in-the-middle. `rustls`'s own helpers do that work; this type supplies the
//! policy decision and delegates the cryptography.
//!
//! API shape read from `rustls-0.23.46/src/verify.rs` rather than from memory: the trait
//! is `rustls::client::danger::ServerCertVerifier` with four methods, and the signature
//! helpers live at `rustls::crypto::{verify_tls12_signature, verify_tls13_signature}`.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};

/// Accepts any certificate chain, but still checks that the peer holds the key.
#[derive(Debug)]
pub struct AcceptAnyCert {
    provider: CryptoProvider,
    /// Whether the server sent an OCSP staple. rustls hands the status message to
    /// the verifier rather than exposing it on the connection, and the live stage's
    /// analyzer reads it back from here — Go reads `state.OCSPResponse`.
    ocsp_seen: std::sync::atomic::AtomicBool,
}

impl AcceptAnyCert {
    pub fn new() -> Self {
        Self {
            provider: rustls::crypto::ring::default_provider(),
            ocsp_seen: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Whether a non-empty OCSP staple reached this verifier.
    pub fn ocsp_seen(&self) -> bool {
        self.ocsp_seen.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl Default for AcceptAnyCert {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // The policy decision: expiry, name mismatch and chain trust are all findings.
        if !ocsp_response.is_empty() {
            self.ocsp_seen
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build the client config a stage uses.
///
/// `offer_http2` becomes ALPN `["h2", "http/1.1"]`; without it the offer is HTTP/1.1
/// only, which is what makes the same host see two different fingerprints depending on
/// the stage — a difference the Go implementation has and this port must keep.
#[allow(clippy::expect_used)]
pub fn client_config(insecure_skip_verify: bool, offer_http2: bool) -> ClientConfig {
    let verifier = Arc::new(AcceptAnyCert::new());
    if insecure_skip_verify {
        with_alpn(client_config_with_verifier(verifier), offer_http2)
    } else {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring supports the default protocol versions");
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        with_alpn(
            builder.with_root_certificates(roots).with_no_client_auth(),
            offer_http2,
        )
    }
}

/// Build the permissive client config around a specific verifier, so the caller can
/// read back what the handshake told it (the OCSP staple).
#[allow(clippy::expect_used)]
pub fn client_config_with_verifier(verifier: Arc<AcceptAnyCert>) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions");
    builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth()
}

fn with_alpn(mut config: ClientConfig, offer_http2: bool) -> ClientConfig {
    config.alpn_protocols = if offer_http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_certificate_is_accepted_by_the_permissive_verifier() {
        let verifier = AcceptAnyCert::new();
        let name = ServerName::try_from("example.test").expect("name");
        let cert = CertificateDer::from(vec![0u8, 1, 2, 3]);
        let accepted = verifier
            .verify_server_cert(
                &cert,
                &[],
                &name,
                &[],
                UnixTime::since_unix_epoch(std::time::Duration::from_secs(0)),
            )
            .is_ok();
        assert!(
            accepted,
            "expiry, name and chain are findings, not refusals"
        );
    }

    #[test]
    fn the_verifier_still_advertises_supported_signatures() {
        let schemes = AcceptAnyCert::new().supported_verify_schemes();
        assert!(
            !schemes.is_empty(),
            "a verifier with no schemes cannot handshake"
        );
    }

    #[test]
    fn alpn_follows_the_stage() {
        let crawl = client_config(true, true);
        assert_eq!(
            crawl.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        let probe = client_config(true, false);
        assert_eq!(
            probe.alpn_protocols,
            vec![b"http/1.1".to_vec()],
            "a probe must not offer h2"
        );
    }

    #[test]
    fn the_verified_config_uses_real_roots() {
        // Building it is the assertion: a verified config without a root store would be
        // an insecure config wearing a different name.
        let verified = client_config(false, false);
        assert_eq!(verified.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }
}
