//! TLS analysis: the full handshake picture the live stage records.
//!
//! Ported from `internal/tls/tls.go` (`AnalyzeTLS`, `parseCert`, the two hashes) and
//! `tlsLeafValid` from `internal/live/live.go`. The Go code sits on `crypto/tls` and
//! `crypto/x509`; this port sits on `rustls` and `x509-parser`, and the places where
//! that substitution shows are named here rather than papered over:
//!
//! - **The analyzer offers no ALPN** (Go's config does not either), so the negotiated
//!   protocol is the server's own choice. The probe connections still offer
//!   `http/1.1` — that divergence is recorded at the profile, not here.
//! - **TLS 1.0/1.1 cannot be handshaked** (rustls+ring floor is 1.2); Go's analyzer
//!   sets MinVersion 1.0. A host serving only TLS 1.0 records a handshake error.
//! - **`client_config_sha256` hashes this client's own offer** (protocol range, the
//!   provider's cipher list, ALPN) — the same semantics Go gives the field (a
//!   constant self-identifier, never a JA3), with rustls's input instead of
//!   crypto/tls's. The value is therefore different from a Go binary's by design.
//! - **`tls_ticket` is always false** (Go reads `TLSUnique`, which rustls does not
//!   export; it is already nil for every TLS 1.3 connection in Go).
//! - **Dialling goes through the guard** (`resolve_public`), which Go's analyzer does
//!   not. Stricter, never looser.
//! - **Unknown subject attributes render `oid=#<hex of the value bytes>`** — the hex
//!   covers the value content only, where Go hexes the whole DER encoding. Rare
//!   attributes only (email, DC); the named attributes render byte-identically.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jsscan_core::timeutil;
use jsscan_net::ja4s::parse_server_hello;
use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConnection, RootCertStore, StreamOwned};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

use crate::connect::resolve_cached;
use crate::tls::{client_config_with_verifier, AcceptAnyCert};

/// The read cap on the recorded server flight, as Go's `recordingConn` sets.
const RECORD_CAP: usize = 64 * 1024;
/// Go's analyzer dials with a ten-second timeout and no separate handshake bound.
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Analyse the TLS a host serves on one port, as the live stage stores it.
///
/// Mirrors Go's `AnalyzeTLS`: a failed dial or handshake is still a record — `valid`
/// false with the reason — because a host that answers the port with garbage is a fact
/// about the host.
pub fn analyze_tls(host: &str, port: u16) -> Value {
    let started = Instant::now();
    let socket = match dial_guarded(host, port) {
        Ok(socket) => socket,
        Err(error) => return error_info(host, port, format!("dial failed: {error}"), started),
    };
    let _ = socket.set_read_timeout(Some(DIAL_TIMEOUT));
    let _ = socket.set_write_timeout(Some(DIAL_TIMEOUT));

    let recorded = Arc::new(Mutex::new(Vec::new()));
    let server_name = match ServerName::try_from(host.to_string()) {
        Ok(name) => name,
        Err(error) => return error_info(host, port, format!("handshake failed: {error}"), started),
    };

    // No ALPN on purpose: the analyzer asks what the server does, not what it picks
    // from our offer. The verifier is ours so the OCSP staple is readable afterwards.
    let verifier = Arc::new(AcceptAnyCert::new());
    let mut config = client_config_with_verifier(verifier.clone());
    config.alpn_protocols = Vec::new();
    let config = Arc::new(config);

    let connection = match ClientConnection::new(Arc::clone(&config), server_name) {
        Ok(connection) => connection,
        Err(error) => return error_info(host, port, format!("handshake failed: {error}"), started),
    };
    let mut stream = StreamOwned::new(
        connection,
        Recording {
            sock: socket,
            recorded,
        },
    );
    let handshake = loop {
        if !stream.conn.is_handshaking() {
            break Ok(());
        }
        match stream.conn.complete_io(&mut stream.sock) {
            Ok(_) => continue,
            Err(error) => break Err(error),
        }
    };
    if let Err(error) = handshake {
        return error_info(host, port, format!("handshake failed: {error}"), started);
    }

    let version = stream.conn.protocol_version();
    let suite = stream
        .conn
        .negotiated_cipher_suite()
        .map(|supported| supported.suite());
    let alpn = stream
        .conn
        .alpn_protocol()
        .map(|protocol| String::from_utf8_lossy(protocol).into_owned())
        .unwrap_or_default();
    let ocsp = verifier.ocsp_seen();
    let certs: Vec<CertificateDer<'static>> = stream
        .conn
        .peer_certificates()
        .map(|chain| chain.to_vec())
        .unwrap_or_default();

    // JA4S is read from the recorded plaintext flight, the only place the
    // ServerHello's extension list and order are visible.
    let flight = stream
        .sock
        .recorded
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let ja4s = parse_server_hello(&flight)
        .map(|hello| jsscan_net::ja4s::ja4s(&hello))
        .unwrap_or_default();

    let version_code = version.map(version_code).unwrap_or(0);
    let suite_code = suite.as_ref().map(cipher_suite_code).unwrap_or(0);

    json!({
        "host": host,
        "port": port,
        "valid": true,
        "version": version.map(version_string).unwrap_or_default(),
        "cipher_suite": suite.as_ref().map(cipher_suite_name).unwrap_or_default(),
        "server_name": host,
        "certificates": certs.iter().map(|cert| cert_info(cert.as_ref())).collect::<Vec<_>>(),
        "client_config_sha256": client_config_hash(&config),
        "server_hello_sha256": server_hello_hash(version_code, suite_code),
        "ja4s": ja4s,
        "alpn": [alpn],
        "ocsp_stapling": ocsp,
        "tls_ticket": false,
        "handshake_ms": started.elapsed().as_millis() as i64,
        "checked_at": timeutil::now_rfc3339_nano(),
    })
}

/// Whether the certificate chain a host presented is one a browser would accept.
///
/// The port of `tlsLeafValid`: the probe dialled with verification off so an expired
/// or mismatched certificate still counts as alive, and validity is decided
/// afterwards against the webpki roots — the same "verify against the system roots,
/// not just the name" reading.
pub fn tls_valid_for(certs: &[CertificateDer<'static>], host: &str) -> bool {
    let Some((leaf, intermediates)) = certs.split_first() else {
        return false;
    };
    let Ok(name) = ServerName::try_from(host.to_string()) else {
        return false;
    };
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    // The provider is named, not defaulted: the workspace compiles both ring and
    // aws-lc, so the process-default lookup panics before any handshake happens.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let Ok(verifier) =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build()
    else {
        return false;
    };
    verifier
        .verify_server_cert(leaf, intermediates, &name, &[], UnixTime::now())
        .is_ok()
}

/// A TCP socket to `host:port`, dialled through the guard: the address tried is an
/// address that was approved.
fn dial_guarded(host: &str, port: u16) -> io::Result<TcpStream> {
    let addresses = resolve_cached(host)?;
    let mut last = None;
    for address in addresses {
        if !jsscan_net::is_public(address) {
            continue;
        }
        match TcpStream::connect_timeout(&std::net::SocketAddr::new(address, port), DIAL_TIMEOUT) {
            Ok(socket) => return Ok(socket),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no address to dial")))
}

/// A socket that remembers the bytes it read: the server's plaintext first flight.
struct Recording {
    sock: TcpStream,
    recorded: Arc<Mutex<Vec<u8>>>,
}

impl Read for Recording {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.sock.read(buffer)?;
        if read > 0 {
            let mut flight = self
                .recorded
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if flight.len() < RECORD_CAP {
                let take = read.min(RECORD_CAP - flight.len());
                flight.extend_from_slice(&buffer[..take]);
            }
        }
        Ok(read)
    }
}

impl Write for Recording {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.sock.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

fn error_info(host: &str, port: u16, error: String, started: Instant) -> Value {
    json!({
        "host": host,
        "port": port,
        "valid": false,
        "version": "",
        "cipher_suite": "",
        "server_name": "",
        "ocsp_stapling": false,
        "tls_ticket": false,
        "handshake_ms": started.elapsed().as_millis() as i64,
        "checked_at": timeutil::now_rfc3339_nano(),
        "error": error,
    })
}

// ── the negotiated parameters, in Go's spellings ──────────────────────────────

fn version_string(version: rustls::ProtocolVersion) -> String {
    match version {
        rustls::ProtocolVersion::TLSv1_0 => "TLS 1.0".into(),
        rustls::ProtocolVersion::TLSv1_1 => "TLS 1.1".into(),
        rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2".into(),
        rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3".into(),
        other => format!("Unknown (0x{:x})", version_code(other)),
    }
}

fn version_code(version: rustls::ProtocolVersion) -> u16 {
    match version {
        rustls::ProtocolVersion::SSLv2 => 0x0002,
        rustls::ProtocolVersion::SSLv3 => 0x0300,
        rustls::ProtocolVersion::TLSv1_0 => 0x0301,
        rustls::ProtocolVersion::TLSv1_1 => 0x0302,
        rustls::ProtocolVersion::TLSv1_2 => 0x0303,
        rustls::ProtocolVersion::TLSv1_3 => 0x0304,
        _ => 0,
    }
}

/// The IANA code of the suites rustls+ring can negotiate. Anything else maps to 0,
/// which is what the hash input of an unrecognised suite deserves.
fn cipher_suite_code(suite: &rustls::CipherSuite) -> u16 {
    use rustls::CipherSuite::*;
    match suite {
        TLS13_AES_128_GCM_SHA256 => 0x1301,
        TLS13_AES_256_GCM_SHA384 => 0x1302,
        TLS13_CHACHA20_POLY1305_SHA256 => 0x1303,
        TLS13_AES_128_CCM_SHA256 => 0x1304,
        TLS13_AES_128_CCM_8_SHA256 => 0x1305,
        TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA => 0xc009,
        TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA => 0xc00a,
        TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA => 0xc013,
        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA => 0xc014,
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => 0xc02b,
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => 0xc02c,
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => 0xc02f,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => 0xc030,
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => 0xcca8,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => 0xcca9,
        _ => 0,
    }
}

/// The cipher suite in Go's spelling: identical names except that rustls prefixes
/// the TLS 1.3 suites with `TLS13_` where Go uses `TLS_`.
fn cipher_suite_name(suite: &rustls::CipherSuite) -> String {
    format!("{suite:?}").replacen("TLS13_", "TLS_", 1)
}

/// SHA-256 over the negotiated version and cipher, in Go's input format.
///
/// Not a JA3S (that would be MD5 over the whole parameter list): a short identity of
/// what the server picked for this handshake.
fn server_hello_hash(version: u16, cipher: u16) -> String {
    let data = format!("{version},{cipher},0,0");
    hex(&Sha256::digest(data.as_bytes()))
}

/// SHA-256 over what this client offers: the protocol range, the cipher list and the
/// ALPN. Constant per binary, and never comparable to another client's — that is the
/// honest reading the field's name carries (research 25).
fn client_config_hash(config: &rustls::ClientConfig) -> String {
    let provider = rustls::crypto::ring::default_provider();
    let ciphers: Vec<String> = provider
        .cipher_suites
        .iter()
        .map(|suite| cipher_suite_code(&suite.suite()).to_string())
        .collect();
    let alpn: Vec<String> = config
        .alpn_protocols
        .iter()
        .map(|protocol| String::from_utf8_lossy(protocol).into_owned())
        .collect();
    let data = format!(
        "772,771,{},{}",
        ciphers.join("-"),
        if alpn.is_empty() {
            String::from("none")
        } else {
            alpn.join("-")
        }
    );
    hex(&Sha256::digest(data.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// ── certificate mapping (Go's parseCert) ──────────────────────────────────────

/// One certificate in the shape Go's `CertInfo` marshals.
///
/// Arrays are always present (Go's reader normalises nil slices to `[]`, so writing
/// the normalised form directly stores what every reader serves).
pub fn cert_info(der: &[u8]) -> Value {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return json!({
            "subject": "", "issuer": "", "serial_number": "",
            "not_before": "0001-01-01T00:00:00Z", "not_after": "0001-01-01T00:00:00Z",
            "dns_names": [], "ip_addresses": [], "is_ca": false,
            "key_usage": [], "ext_key_usage": [],
            "signature_algorithm": "Unknown", "public_key_algorithm": "Unknown",
            "public_key_size": 0, "sha256_fingerprint": "",
            "is_expired": false, "is_expiring_soon": false, "days_until_expiry": 0,
        });
    };
    let tbs = &cert.tbs_certificate;
    let now = now_secs();
    let not_before = tbs.validity.not_before.timestamp();
    let not_after = tbs.validity.not_after.timestamp();
    // Go: int(NotAfter.Sub(now).Hours()/24) — truncation toward zero, not a floor.
    let days_until_expiry = (not_after - now) / 86_400;
    let expired = not_after < now;

    let mut key_usage: Vec<String> = Vec::new();
    if let Ok(Some(extension)) = tbs.key_usage() {
        let usage = extension.value;
        for (set, name) in [
            (usage.digital_signature(), "Digital Signature"),
            (usage.non_repudiation(), "Content Commitment"),
            (usage.key_encipherment(), "Key Encipherment"),
            (usage.data_encipherment(), "Data Encipherment"),
            (usage.key_agreement(), "Key Agreement"),
            (usage.key_cert_sign(), "Cert Sign"),
            (usage.crl_sign(), "CRL Sign"),
        ] {
            if set {
                key_usage.push(name.to_string());
            }
        }
    }

    let mut ext_key_usage: Vec<String> = Vec::new();
    if let Ok(Some(extension)) = tbs.extended_key_usage() {
        let usages = extension.value;
        for (set, name) in [
            (usages.server_auth, "Server Auth"),
            (usages.client_auth, "Client Auth"),
            (usages.code_signing, "Code Signing"),
            (usages.email_protection, "Email Protection"),
            (usages.time_stamping, "Time Stamping"),
            (usages.ocsp_signing, "OCSP Signing"),
        ] {
            if set {
                ext_key_usage.push(name.to_string());
            }
        }
        // Go never renders the unknown EKU OIDs (they land in UnknownExtKeyUsage,
        // which parseCert does not read), so `other` is skipped on purpose.
    }

    let mut dns_names: Vec<String> = Vec::new();
    let mut ip_addresses: Vec<String> = Vec::new();
    if let Ok(Some(extension)) = tbs.subject_alternative_name() {
        for name in &extension.value.general_names {
            match name {
                GeneralName::DNSName(dns) => dns_names.push((*dns).to_string()),
                GeneralName::IPAddress(bytes) => {
                    ip_addresses.push(ip_string(bytes));
                }
                _ => {}
            }
        }
    }

    let signature = cert.signature_algorithm.algorithm.to_id_string();
    let pki = &tbs.subject_pki;
    let key_algorithm = pki.algorithm.algorithm.to_id_string();

    json!({
        "subject": render_name(&tbs.subject),
        "issuer": render_name(&tbs.issuer),
        "serial_number": tbs.serial.to_str_radix(10),
        "not_before": rfc3339(not_before),
        "not_after": rfc3339(not_after),
        "dns_names": dns_names,
        "ip_addresses": ip_addresses,
        "is_ca": tbs.is_ca(),
        "key_usage": key_usage,
        "ext_key_usage": ext_key_usage,
        "signature_algorithm": signature_algorithm_name(&signature),
        "public_key_algorithm": public_key_algorithm_name(&key_algorithm),
        "public_key_size": public_key_size(&key_algorithm, pki),
        "sha256_fingerprint": hex(&Sha256::digest(der)),
        "is_expired": expired,
        "is_expiring_soon": !expired && days_until_expiry <= 30,
        "days_until_expiry": days_until_expiry,
    })
}

fn ip_string(bytes: &[u8]) -> String {
    match bytes.len() {
        4 => bytes
            .iter()
            .map(|byte| byte.to_string())
            .collect::<Vec<_>>()
            .join("."),
        16 => {
            let segments: Vec<String> = bytes
                .chunks(2)
                .map(|pair| format!("{:x}", u16::from_be_bytes([pair[0], pair[1]])))
                .collect();
            segments.join(":")
        }
        _ => String::new(),
    }
}

/// The signature algorithm in Go's spelling, keyed by OID.
fn signature_algorithm_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.2" => "MD2-RSA",
        "1.2.840.113549.1.1.4" => "MD5-RSA",
        "1.2.840.113549.1.1.5" => "SHA1-RSA",
        "1.2.840.113549.1.1.11" => "SHA256-RSA",
        "1.2.840.113549.1.1.12" => "SHA384-RSA",
        "1.2.840.113549.1.1.13" => "SHA512-RSA",
        // Go reads the PSS parameters to pick the hash; SHA-256 is the common case
        // and the divergence is named in the module docs.
        "1.2.840.113549.1.1.10" => "SHA256-RSAPSS",
        "1.2.840.10040.4.3" => "DSA-SHA1",
        "2.16.840.1.101.3.4.3.2" => "DSA-SHA256",
        "1.2.840.10045.4.1" => "ECDSA-SHA1",
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
        "1.2.840.10045.4.3.4" => "ECDSA-SHA512",
        "1.3.101.112" => "PureEd25519",
        _ => "Unknown",
    }
    .to_string()
}

fn public_key_algorithm_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.10040.4.1" => "DSA",
        "1.2.840.10045.2.1" => "ECDSA",
        "1.3.101.112" => "Ed25519",
        "1.3.101.110" => "X25519",
        _ => "Unknown",
    }
    .to_string()
}

/// The key size in bytes, the unit Go's `Size()` returns: RSA by modulus length,
/// ECDSA by curve, Ed25519 always 32.
fn public_key_size(algorithm: &str, pki: &SubjectPublicKeyInfo<'_>) -> i64 {
    match algorithm {
        "1.2.840.113549.1.1.1" => {
            // The modulus INTEGER may carry a leading zero the DER added for sign;
            // Go's big.Int drops it, so the byte count is over the stripped bytes.
            match pki.parsed() {
                Ok(PublicKey::RSA(rsa)) => {
                    let stripped: &[u8] = match rsa.modulus.split_first() {
                        Some((0, rest)) => rest,
                        _ => rsa.modulus,
                    };
                    stripped.len() as i64
                }
                _ => 0,
            }
        }
        "1.2.840.10045.2.1" => {
            let curve = pki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|parameters| parameters.as_oid().ok())
                .map(|oid| oid.to_id_string())
                .unwrap_or_default();
            match curve.as_str() {
                "1.2.840.10045.3.1.7" => 32, // P-256
                "1.3.132.0.34" => 48,        // P-384
                "1.3.132.0.35" => 66,        // P-521
                _ => 0,
            }
        }
        "1.3.101.112" | "1.3.101.110" => 32,
        _ => 0,
    }
}

// ── distinguished names, in Go's pkix.Name.String() rendering ─────────────────

/// Render an X.509 name the way Go's `pkix.Name.String()` does: the named
/// attributes in its fixed build order (country … common name, serial), rendered
/// reversed so common name reads first, values escaped its way, and attributes it
/// does not parse into named fields rendered last as `oid=#hex`.
pub fn render_name(name: &X509Name<'_>) -> String {
    // Field values in Go's ToRDNSequence build order; each value is its own RDN.
    let mut country: Vec<String> = Vec::new();
    let mut province: Vec<String> = Vec::new();
    let mut locality: Vec<String> = Vec::new();
    let mut street: Vec<String> = Vec::new();
    let mut postal: Vec<String> = Vec::new();
    let mut organization: Vec<String> = Vec::new();
    let mut organizational_unit: Vec<String> = Vec::new();
    let mut common_name: Vec<String> = Vec::new();
    let mut serial_number: Vec<String> = Vec::new();
    // RDNs Go does not parse into named fields, kept whole.
    let mut extras: Vec<String> = Vec::new();

    for rdn in name.iter() {
        let mut rendered_rdn: Vec<String> = Vec::new();
        for attribute in rdn.iter() {
            let oid = attribute.attr_type().to_id_string();
            // The inherent `as_str`, not the TryFrom shim: the shim goes through
            // asn1-rs's `Any::as_str`, which refuses PrintableString — exactly the
            // tag country names and serial numbers use.
            let value = attribute.as_str().unwrap_or("");
            match oid.as_str() {
                "2.5.4.6" => country.push(value.to_string()),
                "2.5.4.8" => province.push(value.to_string()),
                "2.5.4.7" => locality.push(value.to_string()),
                "2.5.4.9" => street.push(value.to_string()),
                "2.5.4.17" => postal.push(value.to_string()),
                "2.5.4.10" => organization.push(value.to_string()),
                "2.5.4.11" => organizational_unit.push(value.to_string()),
                // Common name and serial are strings in Go: empty means absent.
                "2.5.4.3" if !value.is_empty() => common_name.push(value.to_string()),
                "2.5.4.5" if !value.is_empty() => serial_number.push(value.to_string()),
                _ => rendered_rdn.push(format!("{oid}=#{}", value_hex(attribute))),
            }
        }
        if !rendered_rdn.is_empty() {
            extras.push(rendered_rdn.join("+"));
        }
    }

    // Go's sequence: extras first (so the reversal puts them last), then the named
    // fields in ToRDNSequence order, one value per RDN.
    let mut sequence: Vec<String> = extras;
    for (values, type_name) in [
        (&country, "C"),
        (&province, "ST"),
        (&locality, "L"),
        (&street, "STREET"),
        (&postal, "POSTALCODE"),
        (&organization, "O"),
        (&organizational_unit, "OU"),
        (&common_name, "CN"),
        (&serial_number, "SERIALNUMBER"),
    ] {
        for value in values {
            sequence.push(format!("{type_name}={}", escape_value(value)));
        }
    }

    sequence.iter().rev().cloned().collect::<Vec<_>>().join(",")
}

/// The value bytes of an attribute, hex-encoded.
///
/// Go hexes the whole DER encoding of the value; the header bytes (tag and length)
/// are not reachable through this parser's types, so the hex covers the content
/// only. Named divergence — it affects the rare attributes Go's map has no name for.
fn value_hex(attribute: &AttributeTypeAndValue<'_>) -> String {
    hex(attribute.attr_value().data)
}

/// Go's value escaping: separators always, edge spaces, a leading hash.
fn escape_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for (index, character) in value.char_indices() {
        let last = index + character.len_utf8() == value.len();
        let escape = match character {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' => true,
            ' ' => index == 0 || last,
            '#' => index == 0,
            _ => false,
        };
        if escape {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

// ── time formatting (Go's time.RFC3339, UTC) ──────────────────────────────────

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// `2006-01-02T15:04:05Z` — the instant Go's `Format(time.RFC3339)` writes for a
/// UTC certificate time.
pub fn rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let seconds_of_day = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        seconds_of_day / 3600,
        (seconds_of_day % 3600) / 60,
        seconds_of_day % 60
    )
}

/// Days since the epoch to a civil date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT_PEM: &str = include_str!("testdata/live_example_cert.pem");

    fn cert_der() -> Vec<u8> {
        let body: String = CERT_PEM
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(body.trim())
            .expect("fixture decodes")
    }

    #[test]
    fn the_fixture_certificate_maps_field_for_field() {
        let info = cert_info(&cert_der());
        assert_eq!(
            info["subject"],
            "SERIALNUMBER=ABC123,CN=live.example,OU=Widgets,O=Test Org,C=DE"
        );
        assert_eq!(info["issuer"], info["subject"], "self-signed");
        assert_eq!(info["public_key_algorithm"], "RSA");
        assert_eq!(info["public_key_size"], 256, "Go's Size() is bytes");
        assert_eq!(info["signature_algorithm"], "SHA256-RSA");
        assert_eq!(info["dns_names"], json!(["live.example", "*.wild.example"]));
        assert_eq!(info["ip_addresses"], json!(["203.0.113.9"]));
        assert_eq!(info["is_ca"], false);
        assert_eq!(info["is_expired"], false);
        assert!(info["days_until_expiry"].as_i64().expect("days") > 190);
        assert!(
            !info["is_expiring_soon"].as_bool().expect("flag"),
            "200 days is not expiring soon"
        );
        assert_eq!(
            info["sha256_fingerprint"]
                .as_str()
                .expect("fingerprint")
                .len(),
            64
        );
        assert_eq!(
            info["not_before"].as_str().expect("not_before").len(),
            "2026-10-30T15:59:44Z".len(),
            "RFC3339 UTC shape"
        );
    }

    #[test]
    fn serial_dates_and_expiry_render_in_go_shapes() {
        let info = cert_info(&cert_der());
        // The fixture's serial is random per run; only the shape is asserted.
        assert!(
            info["serial_number"]
                .as_str()
                .expect("serial")
                .chars()
                .all(|c| c.is_ascii_digit()),
            "decimal, like big.Int.String()"
        );
        let after = info["not_after"].as_str().expect("not_after");
        let (date, time) = after.split_once('T').expect("T separator");
        assert!(after.ends_with('Z'));
        assert_eq!(date.len(), 10);
        assert_eq!(time.len(), 9, "HH:MM:SSZ");
    }

    #[test]
    fn a_garbage_der_yields_the_empty_record_not_a_panic() {
        let info = cert_info(&[0x30, 0x03, 0x02, 0x01, 0x00]);
        assert_eq!(info["subject"], "");
        assert_eq!(info["public_key_size"], 0);
    }

    #[test]
    fn the_hashes_are_stable_vectors() {
        // server_hello_hash: version 772 (0x0304), cipher 4865 (0x1301).
        assert_eq!(
            server_hello_hash(772, 4865),
            hex(&Sha256::digest(b"772,4865,0,0")),
        );
        // The client hash is constant per binary and 64 hex characters long.
        let config = Arc::new(crate::tls::client_config(true, false));
        let hash = client_config_hash(&config);
        assert_eq!(hash.len(), 64);
        let again = client_config_hash(&Arc::new(crate::tls::client_config(true, false)));
        assert_eq!(hash, again, "constant per binary");
    }

    #[test]
    fn cipher_and_version_names_use_go_spellings() {
        assert_eq!(
            cipher_suite_name(&rustls::CipherSuite::TLS13_AES_128_GCM_SHA256),
            "TLS_AES_128_GCM_SHA256"
        );
        assert_eq!(
            cipher_suite_name(&rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256),
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        );
        assert_eq!(version_string(rustls::ProtocolVersion::TLSv1_2), "TLS 1.2");
        assert_eq!(version_code(rustls::ProtocolVersion::TLSv1_3), 0x0304);
        assert_eq!(
            cipher_suite_code(&rustls::CipherSuite::TLS13_AES_128_GCM_SHA256),
            0x1301
        );
    }

    #[test]
    fn validity_checking_names_the_provider_instead_of_panicking() {
        // The production live prober is the only caller; before the fix the
        // process-default provider lookup panicked here — inside a probe thread,
        // killing the scan — because the workspace compiles two crypto providers.
        let garbage = CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
        assert!(!tls_valid_for(&[garbage], "live.example"));
        assert!(!tls_valid_for(&[], "live.example"));
    }

    #[test]
    fn rfc3339_formats_known_instants() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
        // The leap-year day the civil conversion is usually wrong about.
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn escaped_values_follow_go_rules() {
        assert_eq!(escape_value("plain"), "plain");
        assert_eq!(escape_value("a,b"), "a\\,b");
        assert_eq!(escape_value(" lead"), "\\ lead");
        assert_eq!(escape_value("trail "), "trail\\ ");
        assert_eq!(escape_value("#hash"), "\\#hash");
    }

    #[test]
    fn ip_addresses_render_both_families() {
        assert_eq!(ip_string(&[203, 0, 113, 9]), "203.0.113.9");
        assert_eq!(
            ip_string(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]),
            "2001:db8:0:0:0:0:0:1"
        );
    }
}
