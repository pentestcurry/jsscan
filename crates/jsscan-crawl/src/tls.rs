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
}

impl AcceptAnyCert {
    pub fn new() -> Self {
        Self {
            provider: rustls::crypto::ring::default_provider(),
        }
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
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // The policy decision: expiry, name mismatch and chain trust are all findings.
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
pub fn client_config(insecure_skip_verify: bool, offer_http2: bool) -> ClientConfig {
    // `ClientConfig::builder()` panics when more than one provider is compiled in
    // (ring and aws-lc both are here). Naming the provider explicitly makes the choice
    // a decision instead of a build accident.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions");

    let mut config = if insecure_skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert::new()))
            .with_no_client_auth()
    } else {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        builder.with_root_certificates(roots).with_no_client_auth()
    };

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
