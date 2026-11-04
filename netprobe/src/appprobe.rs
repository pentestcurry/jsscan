//! Application-layer identification from the bytes a service returns.
//!
//! The port number is a hint, never the answer: one TCP connection per open
//! port, a greeting read, then a small set of read-only probes. Everything is
//! classified from the response shape (HTTP status line, TLS record, SSH
//! banner, SMB header, RTSP status line, MQTT CONNACK). No exploit payloads,
//! no credential attempts, no new dependency.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

const CONNECT_TIMEOUT: Duration = Duration::from_millis(400);
const READ_TIMEOUT: Duration = Duration::from_millis(400);
const MAX_READ: usize = 16 * 1024;
const DETAIL_MAX: usize = 200;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    pub service: &'static str,
    pub product: String,
    pub version: String,
    pub detail: String,
    /// Certificate fields, filled only by the TLS probe. The Go and Rust
    /// servers store them verbatim; they are evidence, not a trust decision.
    pub tls_subject: String,
    pub tls_issuer: String,
    pub tls_not_after: String,
}

/// Probe one open port and return what answered. `None` means it stayed silent
/// through every probe or answered only with noise; the caller keeps the port
/// as "open, unidentified" rather than guessing.
pub fn probe(ip: Ipv4Addr, port: u16) -> Option<Found> {
    // One connection for the greeting and the HTTP request. A single-threaded
    // embedded server keeps handling the first connection, so a second one can
    // sit in its backlog and time out; asking on the same socket avoids that.
    if let Some(mut stream) = connect(ip, port) {
        let greeting = read_some(&mut stream);
        debug(ip, port, "greeting", &greeting);
        if !greeting.is_empty() {
            if let Some(found) = classify(&greeting, port) {
                return Some(found);
            }
        }
        // HTTP is the cheapest request with no side effect, and its error pages
        // still identify the server.
        if stream.write_all(http_probe(ip).as_bytes()).is_ok() {
            let reply = read_until_idle(&mut stream);
            debug(ip, port, "http", &reply);
            // A TLS alert is the server saying "not HTTP"; continue to the
            // ClientHello so the certificate is still collected.
            if !reply.is_empty() && !is_tls_alert(&reply) {
                if let Some(found) = classify(&reply, port) {
                    return Some(found);
                }
            }
        }
    }
    // A ServerHello or a certificate with a subject/SAN identifies the TLS endpoint.
    if let Some(found) = tls_probe(ip, port) {
        return Some(found);
    }
    if let Some(found) = exchange(ip, port, &smb_negotiate()).and_then(|buf| classify(&buf, port)) {
        return Some(found);
    }
    if let Some(found) =
        exchange(ip, port, rtsp_options(ip, port).as_bytes()).and_then(|buf| classify(&buf, port))
    {
        return Some(found);
    }
    if let Some(found) = exchange(ip, port, &mqtt_connect()).and_then(|buf| classify(&buf, port)) {
        return Some(found);
    }
    None
}

/// Classify a response buffer. The port is only a tiebreaker for greetings that
/// genuinely look alike (FTP and SMTP both begin with 220).
pub fn classify(buf: &[u8], port: u16) -> Option<Found> {
    if buf.is_empty() {
        return None;
    }
    if is_tls(buf) {
        return Some(tls_found());
    }
    if buf.starts_with(b"HTTP/") {
        return Some(http_found(buf));
    }
    if buf.starts_with(b"RTSP/") {
        return Some(plain("rtsp", "RTSP", first_line(buf)));
    }
    if buf.starts_with(b"SSH-") {
        return Some(ssh_found(buf));
    }
    if buf.starts_with(b"RFB ") {
        return Some(plain("vnc", "VNC", first_line(buf)));
    }
    if is_smb(buf) {
        return Some(plain("smb", "SMB", "SMB negotiate response"));
    }
    if is_mqtt(buf) {
        return Some(plain("mqtt", "MQTT", "CONNACK"));
    }
    if is_mysql(buf) {
        return Some(plain("mysql", "MySQL", "server greeting"));
    }
    if buf[0] == 0xff && buf.len() > 1 {
        return Some(plain("telnet", "Telnet", "IAC negotiation"));
    }
    let text = String::from_utf8_lossy(buf);
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("+ok") {
        return Some(plain("pop3", "POP3", first_line(buf)));
    }
    if lower.starts_with("* ok") {
        return Some(plain("imap", "IMAP", first_line(buf)));
    }
    if lower.starts_with("220") {
        if lower.contains("smtp") || lower.contains("esmtp") {
            return Some(plain("smtp", "SMTP", first_line(buf)));
        }
        if lower.contains("ftp") || port == 21 {
            return Some(plain("ftp", "FTP", first_line(buf)));
        }
        if port == 25 {
            return Some(plain("smtp", "SMTP", first_line(buf)));
        }
    }
    None
}

fn exchange(ip: Ipv4Addr, port: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let mut stream = connect(ip, port)?;
    stream.write_all(payload).ok()?;
    let buf = read_some(&mut stream);
    if buf.is_empty() {
        None
    } else {
        Some(buf)
    }
}

/// Read until the server closes (HTTP/1.0 + Connection: close), the read
/// timeout fires, or the cap is reached. The body carries the title and the
/// generator meta tag, so a single `read` is not enough.
fn read_until_idle(stream: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
        if out.len() >= MAX_READ {
            break;
        }
    }
    out
}

/// Set JSSCAN_APP_PROBE_DEBUG=1 to see what each phase received. Off by default
/// because banners can carry target-controlled text.
fn debug(ip: Ipv4Addr, port: u16, phase: &str, bytes: &[u8]) {
    if std::env::var_os("JSSCAN_APP_PROBE_DEBUG").is_none() {
        return;
    }
    let text = String::from_utf8_lossy(bytes);
    eprintln!(
        "appprobe {ip}:{port} {phase} len={} {:?}",
        bytes.len(),
        text.chars().take(160).collect::<String>()
    );
}

fn connect(ip: Ipv4Addr, port: u16) -> Option<TcpStream> {
    let stream = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), CONNECT_TIMEOUT).ok()?;
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_nodelay(true);
    Some(stream)
}

fn read_some(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = [0u8; MAX_READ];
    match stream.read(&mut buf) {
        Ok(0) | Err(_) => Vec::new(),
        Ok(n) => buf[..n].to_vec(),
    }
}

fn http_probe(ip: Ipv4Addr) -> String {
    format!(
        "GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: jsscan-netprobe/1\r\nAccept: text/html,*/*\r\nConnection: close\r\n\r\n"
    )
}

fn rtsp_options(ip: Ipv4Addr, port: u16) -> String {
    format!(
        "OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: jsscan-netprobe/1\r\n\r\n"
    )
}

fn tls_found() -> Found {
    plain("tls", "TLS", "TLS record")
}

fn plain(service: &'static str, product: &str, detail: impl AsRef<str>) -> Found {
    Found {
        service,
        product: product.to_string(),
        detail: sanitize(detail.as_ref()),
        ..Default::default()
    }
}

fn http_found(buf: &[u8]) -> Found {
    let text = String::from_utf8_lossy(buf);
    let head = text
        .split_once("\r\n\r\n")
        .map(|(head, _)| head)
        .unwrap_or(text.as_ref());
    let mut product = String::new();
    let mut version = String::new();
    let mut date = String::new();
    for line in head.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("server") {
            let value = value.trim();
            let (p, v) = value.split_once('/').unwrap_or((value, ""));
            product = p.trim().to_string();
            version = v.trim().to_string();
        }
        if name.eq_ignore_ascii_case("date") {
            date = value.trim().to_string();
        }
    }
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("");
    let mut detail = first_line(buf);
    if let Some(title) = html_title(body) {
        detail.push_str(&format!(" · title: {title}"));
    }
    if let Some(generator) = meta_generator(body) {
        detail.push_str(&format!(" · generator: {generator}"));
    }
    if !date.is_empty() {
        detail.push_str(&format!(" · date: {date}"));
    }
    Found {
        service: "http",
        product,
        version,
        detail: sanitize(&detail),
        ..Default::default()
    }
}

/// The `<title>` text, whitespace collapsed. ASCII lowercasing preserves byte
/// offsets, so the slice from the original string is safe.
fn html_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open = lower[start..].find('>')? + start;
    let close = lower[open + 1..].find("</title")? + open + 1;
    let title = collapse_ws(&body[open + 1..close]);
    if title.is_empty() {
        None
    } else {
        Some(truncate(&title, 120))
    }
}

/// `<meta name="generator" content="...">`, in either attribute order.
fn meta_generator(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let mut offset = 0;
    while let Some(rel) = lower[offset..].find("<meta") {
        let start = offset + rel;
        let Some(rel_end) = lower[start..].find('>') else {
            break;
        };
        let end = start + rel_end;
        if lower[start..end].contains("generator") {
            if let Some(value) = attr_value(&body[start..end], "content") {
                let value = collapse_ws(&value);
                if !value.is_empty() {
                    return Some(truncate(&value, 120));
                }
            }
        }
        offset = end + 1;
    }
    None
}

fn attr_value(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut offset = 0;
    while let Some(rel) = lower[offset..].find(name) {
        let start = offset + rel;
        if start > 0 && !lower.as_bytes()[start - 1].is_ascii_whitespace() {
            offset = start + name.len();
            continue;
        }
        let rest = tag[start + name.len()..].trim_start();
        if let Some(after_eq) = rest.strip_prefix('=') {
            let after_eq = after_eq.trim_start();
            if let Some(quote) = after_eq.chars().next().filter(|c| *c == '"' || *c == '\'') {
                let value = &after_eq[1..];
                if let Some(end) = value.find(quote) {
                    return Some(value[..end].to_string());
                }
            } else {
                let end = after_eq
                    .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
                    .unwrap_or(after_eq.len());
                return Some(after_eq[..end].to_string());
            }
        }
        offset = start + name.len();
    }
    None
}

fn collapse_ws(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn ssh_found(buf: &[u8]) -> Found {
    let banner = first_line(buf);
    let software = banner
        .strip_prefix("SSH-2.0-")
        .or_else(|| banner.strip_prefix("SSH-1.99-"))
        .or_else(|| banner.strip_prefix("SSH-1.5-"))
        .unwrap_or(banner.as_str());
    // `OpenSSH_8.9p1 Ubuntu-3ubuntu0.1` -> product OpenSSH, version 8.9p1.
    // The distribution suffix stays in `detail`, matching the nmap -sV shape.
    let (product, version) = match software.split_once('_') {
        Some((product, rest)) => (
            product.to_string(),
            rest.split_whitespace().next().unwrap_or(rest).to_string(),
        ),
        None => (software.to_string(), String::new()),
    };
    Found {
        service: "ssh",
        product,
        version,
        detail: sanitize(&banner),
        ..Default::default()
    }
}

/// A TLS record: handshake 0x16 or alert 0x15, version 0x03xx.
pub fn is_tls(buf: &[u8]) -> bool {
    buf.len() >= 3 && matches!(buf[0], 0x15 | 0x16) && buf[1] == 0x03
}

/// An alert specifically. A plaintext HTTP request sent to a TLS listener gets
/// one of these, and the caller must keep going to the ClientHello rather than
/// settling for "TLS, no identity".
pub fn is_tls_alert(buf: &[u8]) -> bool {
    buf.len() >= 3 && buf[0] == 0x15 && buf[1] == 0x03
}

fn tls_probe(ip: Ipv4Addr, port: u16) -> Option<Found> {
    let mut stream = connect(ip, port)?;
    stream.write_all(&client_hello()).ok()?;
    let (raw, certificate) = read_tls(&mut stream);
    if certificate.is_none() && !is_tls(&raw) {
        return None;
    }
    if let Some(der) = certificate {
        if let Some(identity) = certificate_identity(&der) {
            return Some(Found {
                service: "tls",
                product: identity.product,
                detail: sanitize(&identity.detail),
                tls_subject: sanitize(&identity.subject),
                tls_issuer: sanitize(&identity.issuer),
                tls_not_after: identity.not_after,
                ..Default::default()
            });
        }
    }
    Some(tls_found())
}

/// Reassemble TLS records and the handshake stream they carry. The certificate
/// can span records, so the parser accumulates handshake bytes, not raw reads.
fn read_tls(stream: &mut TcpStream) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut raw = Vec::new();
    let mut pending = Vec::new();
    let mut handshake = Vec::new();
    let deadline = Instant::now() + Duration::from_millis(1200);
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline && raw.len() < 64 * 1024 {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => pending.extend_from_slice(&buf[..n]),
        }
        loop {
            if pending.len() < 5 {
                break;
            }
            let kind = pending[0];
            let len = u16::from_be_bytes([pending[3], pending[4]]) as usize;
            if pending.len() < 5 + len {
                break;
            }
            let record = pending[..5 + len].to_vec();
            pending.drain(..5 + len);
            if kind == 22 {
                handshake.extend_from_slice(&record[5..]);
            }
            raw.extend_from_slice(&record);
            if let Some(cert) = certificate_from_handshake(&handshake) {
                return (raw, Some(cert));
            }
        }
    }
    (raw, certificate_from_handshake(&handshake))
}

/// TLS 1.2 Certificate (handshake type 11): a 3-byte list length, then a 3-byte
/// certificate length and the DER. TLS 1.3 is not offered by our ClientHello.
fn certificate_from_handshake(buf: &[u8]) -> Option<Vec<u8>> {
    let mut offset = 0;
    while offset + 4 <= buf.len() {
        let kind = buf[offset];
        let len = ((buf[offset + 1] as usize) << 16)
            | ((buf[offset + 2] as usize) << 8)
            | buf[offset + 3] as usize;
        let start = offset + 4;
        let end = start.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        if kind == 11 {
            let body = &buf[start..end];
            if body.len() < 6 {
                return None;
            }
            let cert_len =
                ((body[3] as usize) << 16) | ((body[4] as usize) << 8) | body[5] as usize;
            return body.get(6..6 + cert_len).map(|cert| cert.to_vec());
        }
        offset = end;
    }
    None
}

struct CertIdentity {
    product: String,
    detail: String,
    subject: String,
    issuer: String,
    not_after: String,
}

/// The certificate's display identity, and the three fields the store keeps.
/// Nothing here validates trust: the device offered the certificate, and it is
/// evidence of what is listening.
fn certificate_identity(der: &[u8]) -> Option<CertIdentity> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let subject_cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|value| value.as_str().ok())
        .map(str::to_string);
    let subject_o = cert
        .subject()
        .iter_organization()
        .next()
        .and_then(|value| value.as_str().ok())
        .map(str::to_string);
    let issuer_cn = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|value| value.as_str().ok())
        .map(str::to_string);
    let issuer_o = cert
        .issuer()
        .iter_organization()
        .next()
        .and_then(|value| value.as_str().ok())
        .map(str::to_string);
    let subject = join_name(&subject_cn, &subject_o);
    let issuer = join_name(&issuer_cn, &issuer_o);
    let mut parts = Vec::new();
    if !subject.is_empty() {
        parts.push(subject.clone());
    }
    if !issuer.is_empty() {
        parts.push(format!("issuer {issuer}"));
    }
    let sans = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(name) => Some((*name).to_string()),
                    GeneralName::IPAddress(bytes) => ip_from_bytes(bytes),
                    _ => None,
                })
                .collect::<Vec<String>>()
        })
        .unwrap_or_default();
    if !sans.is_empty() {
        parts.push(format!("SAN={}", sans.join(",")));
    }
    if parts.is_empty() {
        return None;
    }
    let product = subject_o
        .or(issuer_o)
        .or(subject_cn)
        .or(issuer_cn)
        .unwrap_or_else(|| "TLS".to_string());
    Some(CertIdentity {
        product,
        detail: parts.join("; "),
        subject,
        issuer,
        not_after: rfc3339_from_unix(cert.validity().not_after.timestamp()),
    })
}

fn join_name(common_name: &Option<String>, organization: &Option<String>) -> String {
    let mut parts = Vec::new();
    if let Some(value) = common_name {
        parts.push(format!("CN={value}"));
    }
    if let Some(value) = organization {
        parts.push(format!("O={value}"));
    }
    parts.join("; ")
}

/// Seconds since the Unix epoch as RFC3339 (UTC), without a calendar crate.
fn rfc3339_from_unix(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        (rest % 3600) / 60,
        rest % 60
    )
}

/// Howard Hinnant's days-from-civil inverse; proleptic Gregorian, no leap table.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn ip_from_bytes(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        4 => Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()),
        16 => {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(bytes);
            Some(Ipv6Addr::from(raw).to_string())
        }
        _ => None,
    }
}

fn is_smb(buf: &[u8]) -> bool {
    if buf.len() < 8 {
        return false;
    }
    let tag = &buf[4..8];
    tag == &b"\xffSMB"[..] || tag == &b"\xfeSMB"[..] || tag == &b"\xfdSMB"[..]
}

fn is_mqtt(buf: &[u8]) -> bool {
    buf.len() >= 2 && buf[0] == 0x20 && buf[1] == 0x02
}

fn is_mysql(buf: &[u8]) -> bool {
    buf.len() >= 5 && buf[4] == 0x0a
}

/// A TLS 1.2 ClientHello with four common suites. No SNI, because the target is
/// an address rather than a name; a default certificate is enough to identify
/// the protocol.
pub fn client_hello() -> Vec<u8> {
    let ciphers: [u8; 8] = [0x00, 0x2f, 0x00, 0x35, 0x00, 0x9c, 0x00, 0x9d];
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0x11; 32]); // deterministic random
    body.push(0x00); // session id
    body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    body.extend_from_slice(&ciphers);
    body.extend_from_slice(&[0x01, 0x00]); // null compression

    let mut handshake = vec![0x01];
    let len = body.len();
    handshake.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    handshake.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// SMB1 Negotiate Protocol with the `NT LM 0.12` dialect. A real SMB server
/// answers with an SMB header; a non-SMB service ignores it.
pub fn smb_negotiate() -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&[0x00, 0x00, 0x00, 0x2f]); // NetBIOS session, 47 bytes
    p.extend_from_slice(b"\xffSMB");
    p.push(0x72); // Negotiate Protocol
    p.extend_from_slice(&[0, 0, 0, 0]); // status
    p.push(0x18); // flags
    p.extend_from_slice(&[0x53, 0xc8]); // flags2
    p.extend_from_slice(&[0, 0]); // PID high
    p.extend_from_slice(&[0; 8]); // signature
    p.extend_from_slice(&[0, 0]); // reserved
    p.extend_from_slice(&[0, 0]); // TID
    p.extend_from_slice(&[0, 0]); // PID
    p.extend_from_slice(&[0, 0]); // UID
    p.extend_from_slice(&[0, 0]); // MID
    p.push(0x00); // word count
    p.extend_from_slice(&0x000cu16.to_le_bytes());
    p.push(0x02);
    p.extend_from_slice(b"NT LM 0.12\0");
    p
}

/// MQTT 3.1.1 CONNECT with a clean session and one client id. A broker answers
/// with CONNACK (0x20 0x02).
pub fn mqtt_connect() -> Vec<u8> {
    let mut p = vec![0x10, 0x12];
    p.extend_from_slice(&[0x00, 0x04]);
    p.extend_from_slice(b"MQTT");
    p.extend_from_slice(&[0x04, 0x02, 0x00, 0x3c]);
    p.extend_from_slice(&[0x00, 0x06]);
    p.extend_from_slice(b"jsscan");
    p
}

fn first_line(buf: &[u8]) -> String {
    let text = String::from_utf8_lossy(buf);
    text.lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string()
}

fn sanitize(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(DETAIL_MAX)
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn http_status_and_server_header_identify_the_service() {
        let found = classify(b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n", 80).expect("http");
        assert_eq!(found.service, "http");
        assert_eq!(found.product, "nginx");
        assert_eq!(found.version, "1.24.0");
        assert_eq!(found.detail, "HTTP/1.1 200 OK");
    }

    #[test]
    fn http_date_header_is_kept_for_skew() {
        let response = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nDate: Wed, 21 Oct 2015 07:28:00 GMT\r\n\r\n";
        let found = classify(response, 80).expect("http");
        assert!(
            found.detail.contains("date: Wed, 21 Oct 2015 07:28:00 GMT"),
            "{}",
            found.detail
        );
    }

    #[test]
    fn http_body_self_describes_title_and_generator() {
        let response = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49\r\n\r\n<html><head><title>\n  Wazuh\n</title><meta name=\"generator\" content=\"WordPress 6.4\"></head></html>";
        let found = classify(response, 80).expect("http");
        assert_eq!(found.product, "Apache");
        assert_eq!(found.version, "2.4.49");
        assert!(found.detail.contains("title: Wazuh"), "{}", found.detail);
        assert!(
            found.detail.contains("generator: WordPress 6.4"),
            "{}",
            found.detail
        );
    }

    #[test]
    fn the_generator_attribute_order_does_not_matter() {
        let response = b"HTTP/1.0 200 OK\r\n\r\n<meta content='Drupal 10' name='Generator'>";
        let found = classify(response, 80).expect("http");
        assert!(
            found.detail.contains("generator: Drupal 10"),
            "{}",
            found.detail
        );
    }

    #[test]
    fn a_viewport_meta_is_not_a_generator() {
        let response =
            b"HTTP/1.0 200 OK\r\n\r\n<meta name=\"viewport\" content=\"width=device-width\">";
        let found = classify(response, 80).expect("http");
        assert!(!found.detail.contains("generator"), "{}", found.detail);
    }

    fn certificate_handshake(der: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        let list = 3 + der.len();
        body.extend_from_slice(&[(list >> 16) as u8, (list >> 8) as u8, list as u8]);
        body.extend_from_slice(&[
            (der.len() >> 16) as u8,
            (der.len() >> 8) as u8,
            der.len() as u8,
        ]);
        body.extend_from_slice(der);
        let mut handshake = vec![11];
        let len = body.len();
        handshake.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        handshake.extend_from_slice(&body);
        handshake
    }

    #[test]
    fn a_certificate_handshake_yields_the_first_der() {
        let der = b"\x30\x03\x02\x01\x01";
        let handshake = certificate_handshake(der);
        assert_eq!(
            certificate_from_handshake(&handshake).as_deref(),
            Some(&der[..])
        );
    }

    #[test]
    fn a_certificate_subject_organization_and_san_are_read() {
        let der = include_bytes!("testdata/identity.der");
        let identity = certificate_identity(der).expect("identity");
        assert_eq!(identity.product, "Wazuh");
        assert!(
            identity.detail.contains("CN=wazuh-master-dashboard"),
            "{}",
            identity.detail
        );
        assert!(
            identity.detail.contains("wazuh.local"),
            "{}",
            identity.detail
        );
        assert!(
            identity.detail.contains("192.168.29.20"),
            "{}",
            identity.detail
        );
        assert!(
            identity.subject.contains("CN=wazuh-master-dashboard"),
            "{}",
            identity.subject
        );
        assert!(!identity.issuer.is_empty(), "the issuer is recorded");
        assert!(
            identity.not_after.contains('T') && identity.not_after.ends_with('Z'),
            "RFC3339: {}",
            identity.not_after
        );
    }

    #[test]
    fn epoch_seconds_format_as_rfc3339() {
        assert_eq!(rfc3339_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_from_unix(86_400), "1970-01-02T00:00:00Z");
        assert_eq!(rfc3339_from_unix(1_704_067_200), "2024-01-01T00:00:00Z");
        assert_eq!(rfc3339_from_unix(1_704_067_201), "2024-01-01T00:00:01Z");
    }

    #[test]
    fn tls_records_are_reassembled_until_the_certificate() {
        let der = b"\x30\x03\x02\x01\x01";
        let handshake = certificate_handshake(der);
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(&record);
            }
        });
        let mut stream = TcpStream::connect(addr).expect("connect");
        let (raw, certificate) = read_tls(&mut stream);
        assert!(is_tls(&raw));
        assert_eq!(certificate.as_deref(), Some(&der[..]));
    }

    #[test]
    fn an_ssh_banner_splits_product_and_version() {
        let found = classify(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n", 22).expect("ssh");
        assert_eq!(found.service, "ssh");
        assert_eq!(found.product, "OpenSSH");
        assert_eq!(found.version, "8.9p1");
    }

    #[test]
    fn a_tls_alert_to_plaintext_http_is_still_tls() {
        let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        assert!(is_tls_alert(&alert));
        let found = classify(&alert, 443).expect("tls");
        assert_eq!(found.service, "tls");
    }

    #[test]
    fn smb_rtsp_mqtt_mysql_vnc_and_telnet_are_recognised_by_shape() {
        let smb = [0u8, 0, 0, 0x2f, b'\xff', b'S', b'M', b'B', 0x72];
        assert_eq!(classify(&smb, 445).expect("smb").service, "smb");

        assert_eq!(
            classify(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n", 554)
                .expect("rtsp")
                .service,
            "rtsp"
        );
        assert_eq!(
            classify(&[0x20, 0x02, 0x00, 0x00], 1883)
                .expect("mqtt")
                .service,
            "mqtt"
        );
        assert_eq!(
            classify(&[0x4a, 0, 0, 0, 0x0a, 0x38, 0x2e, 0x30], 3306)
                .expect("mysql")
                .service,
            "mysql"
        );
        assert_eq!(
            classify(b"RFB 003.008\n", 5900).expect("vnc").service,
            "vnc"
        );
        assert_eq!(
            classify(&[0xff, 0xfd, 0x18], 23).expect("telnet").service,
            "telnet"
        );
    }

    #[test]
    fn a_greeting_with_no_discriminator_is_not_guessed() {
        assert!(classify(b"\x00\x01\x02\x03", 9999).is_none());
        assert!(classify(b"", 80).is_none());
    }

    #[test]
    fn the_client_hello_is_a_tls_handshake() {
        let hello = client_hello();
        assert_eq!(hello[0], 0x16);
        assert_eq!(hello[1], 0x03);
        assert_eq!(hello[5], 0x01, "ClientHello handshake type");
        assert!(is_tls(&hello));
    }

    #[test]
    fn smb_and_mqtt_requests_have_their_expected_headers() {
        let smb = smb_negotiate();
        assert_eq!(&smb[4..8], &b"\xffSMB"[..]);
        assert_eq!(smb[8], 0x72);
        let mqtt = mqtt_connect();
        assert_eq!(mqtt[0], 0x10);
        assert_eq!(&mqtt[2..6], &[0x00u8, 0x04, b'M', b'Q'][..]);
    }

    #[test]
    fn probe_reads_a_greeting_from_a_real_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.6\r\n");
            }
        });
        let found = probe(Ipv4Addr::LOCALHOST, port).expect("probe");
        assert_eq!(found.service, "ssh");
        assert_eq!(found.product, "OpenSSH");
        assert_eq!(found.version, "9.6");
    }
}
