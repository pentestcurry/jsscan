//! Wire format, protocol v1: one JSON object per line on stdout.
//!
//! Every event carries `v` and `event`; all other fields are optional and are
//! omitted when absent, so the Go side can decode into one flat struct and
//! ignore unknown fields. Events are flushed per line because the reader is a
//! streaming decoder on the other side of a pipe.

use serde::Serialize;
use std::io::{self, Write};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Certificate identity as the TLS probe hands it over. Empty strings are
/// omitted from the wire, so an old reader sees exactly what it saw before.
#[derive(Debug, Default, Clone, Copy)]
pub struct TlsIdentity<'a> {
    pub subject: &'a str,
    pub issuer: &'a str,
    pub not_after: &'a str,
}

#[derive(Serialize, Default)]
pub struct Event {
    pub v: u8,
    pub event: &'static str,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostnames: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<String>>,
    /// Facts the device published about itself (`mdns:model=...`,
    /// `dhcp:vendor_class=...`), as opposed to facts we inferred.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u8>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Application identification from the response shape. `product_version` is
    /// deliberately separate from the helper's own `version` field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Certificate identity, carried on the application-probe port event.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_not_after: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub done: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosts: Option<u32>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub packets_sent: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub iface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cidr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl Event {
    pub fn new(event: &'static str) -> Self {
        Event {
            v: 1,
            event,
            ..Default::default()
        }
    }

    pub fn hello(iface: &str, cidr: &str) -> Self {
        let mut e = Event::new("hello");
        e.iface = Some(iface.to_string());
        e.cidr = Some(cidr.to_string());
        e.capable = Some(true);
        e.version = Some(VERSION.to_string());
        e
    }

    pub fn host(
        ip: &str,
        mac: Option<&str>,
        vendor: Option<&str>,
        hostnames: Vec<String>,
        sources: Vec<String>,
    ) -> Self {
        let mut e = Event::new("host");
        e.ip = Some(ip.to_string());
        e.mac = mac.map(str::to_string);
        e.vendor = vendor.map(str::to_string);
        if !hostnames.is_empty() {
            e.hostnames = Some(hostnames);
        }
        e.sources = Some(sources);
        e
    }

    pub fn port(ip: &str, port: u16, state: &str, ttl: Option<u8>) -> Self {
        let mut e = Event::new("port");
        e.ip = Some(ip.to_string());
        e.port = Some(port);
        e.state = Some(state.to_string());
        e.ttl = ttl;
        e
    }

    /// A second port event for a port that already answered SYN: this one
    /// carries what the application said, not just that the port is open.
    pub fn service(
        ip: &str,
        port: u16,
        service: &str,
        product: &str,
        version: &str,
        detail: &str,
        tls: TlsIdentity<'_>,
    ) -> Self {
        let mut e = Event::new("port");
        e.ip = Some(ip.to_string());
        e.port = Some(port);
        e.state = Some("open".to_string());
        e.service = Some(service.to_string());
        if !product.is_empty() {
            e.product = Some(product.to_string());
        }
        if !version.is_empty() {
            e.product_version = Some(version.to_string());
        }
        if !detail.is_empty() {
            e.detail = Some(detail.to_string());
        }
        if !tls.subject.is_empty() {
            e.tls_subject = Some(tls.subject.to_string());
        }
        if !tls.issuer.is_empty() {
            e.tls_issuer = Some(tls.issuer.to_string());
        }
        if !tls.not_after.is_empty() {
            e.tls_not_after = Some(tls.not_after.to_string());
        }
        e.method = Some("app-probe".to_string());
        e
    }

    pub fn progress(phase: &str, done: u32, total: u32, hosts: u32) -> Self {
        let mut e = Event::new("progress");
        e.phase = Some(phase.to_string());
        e.done = Some(done);
        e.total = Some(total);
        e.hosts = Some(hosts);
        e
    }

    pub fn done(hosts: u32, packets_sent: u64, duration_ms: u64) -> Self {
        let mut e = Event::new("done");
        e.hosts = Some(hosts);
        e.packets_sent = Some(packets_sent);
        e.duration_ms = Some(duration_ms);
        e
    }

    pub fn error(code: &str, message: &str) -> Self {
        let mut e = Event::new("error");
        e.code = Some(code.to_string());
        e.message = Some(message.to_string());
        e
    }
}

pub fn emit(out: &mut impl Write, event: &Event) -> io::Result<()> {
    serde_json::to_writer(&mut *out, event)?;
    out.write_all(b"\n")?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_event_omits_absent_fields() {
        let line = serde_json::to_string(&Event::host(
            "10.0.0.5",
            None,
            None,
            Vec::new(),
            vec!["passive-arp".into()],
        ))
        .expect("serialise");
        assert!(line.contains("\"v\":1"), "{line}");
        assert!(line.contains("\"event\":\"host\""), "{line}");
        assert!(line.contains("\"ip\":\"10.0.0.5\""), "{line}");
        assert!(
            !line.contains("\"mac\""),
            "absent mac must not be emitted: {line}"
        );
        assert!(
            !line.contains("\"hostnames\""),
            "no names means no field: {line}"
        );
        assert!(
            !line.contains("\"port\""),
            "host event must not carry a port: {line}"
        );
    }

    #[test]
    fn host_event_carries_names_when_present() {
        let line = serde_json::to_string(&Event::host(
            "10.0.0.5",
            None,
            None,
            vec!["printer.local".into()],
            vec!["mdns".into()],
        ))
        .expect("serialise");
        assert!(line.contains("\"hostnames\":[\"printer.local\"]"), "{line}");
    }

    #[test]
    fn error_event_carries_code_and_message() {
        let line =
            serde_json::to_string(&Event::error("perm", "raw socket: operation not permitted"))
                .expect("serialise");
        assert!(line.contains("\"code\":\"perm\""));
        assert!(line.contains("\"message\":\"raw socket"));
    }

    #[test]
    fn a_service_event_carries_the_certificate_when_present() {
        let line = serde_json::to_string(&Event::service(
            "10.0.0.5",
            443,
            "tls",
            "Wazuh",
            "",
            "CN=wazuh",
            TlsIdentity {
                subject: "CN=wazuh",
                issuer: "CN=lab",
                not_after: "2026-11-04T00:00:00Z",
            },
        ))
        .expect("serialise");
        assert!(line.contains("\"tls_subject\":\"CN=wazuh\""), "{line}");
        assert!(line.contains("\"tls_issuer\":\"CN=lab\""), "{line}");
        assert!(
            line.contains("\"tls_not_after\":\"2026-11-04T00:00:00Z\""),
            "{line}"
        );
    }

    #[test]
    fn a_plain_service_event_omits_the_certificate_fields() {
        let line = serde_json::to_string(&Event::service(
            "10.0.0.5",
            80,
            "http",
            "nginx",
            "1.24",
            "HTTP/1.1 200 OK",
            TlsIdentity::default(),
        ))
        .expect("serialise");
        assert!(!line.contains("tls_"), "{line}");
    }
}
