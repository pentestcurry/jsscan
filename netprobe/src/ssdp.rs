//! SSDP/UPnP self-description.
//!
//! One M-SEARCH on the link-local multicast group, then a bounded, read-only
//! fetch of each responder's `LOCATION`. The fetch is deliberately strict: the
//! URL must be `http://`, its host must be an IPv4 literal equal to the
//! responder, and that address must be inside the scanned CIDR. A device cannot
//! point the probe at another host, at a hostname, or at a redirect.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use crate::Cidr;

const SSDP_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const SSDP_PORT: u16 = 1900;
const DISCOVERY_WINDOW: Duration = Duration::from_millis(1800);
const FETCH_BUDGET: Duration = Duration::from_secs(8);
const MAX_RESPONSES: usize = 64;
const MAX_DESCRIPTIONS: usize = 24;
const MAX_BODY: usize = 64 * 1024;
const MAX_VALUE: usize = 160;
const MAX_SERVICES: usize = 8;

#[derive(Clone)]
pub struct Responder {
    pub ip: Ipv4Addr,
    location: String,
    server: String,
    friendly_name: String,
    manufacturer: String,
    model: String,
    model_number: String,
    serial: String,
    device_type: String,
    services: Vec<String>,
}

impl Default for Responder {
    fn default() -> Self {
        Responder {
            ip: Ipv4Addr::UNSPECIFIED,
            location: String::new(),
            server: String::new(),
            friendly_name: String::new(),
            manufacturer: String::new(),
            model: String::new(),
            model_number: String::new(),
            serial: String::new(),
            device_type: String::new(),
            services: Vec::new(),
        }
    }
}

impl Responder {
    fn merge_headers(&mut self, headers: Headers) {
        if self.location.is_empty() {
            self.location = headers.location;
        }
        if self.server.is_empty() {
            self.server = headers.server;
        }
    }

    fn merge_description(&mut self, description: Description) {
        if self.friendly_name.is_empty() {
            self.friendly_name = description.friendly_name;
        }
        if self.manufacturer.is_empty() {
            self.manufacturer = description.manufacturer;
        }
        if self.model.is_empty() {
            self.model = description.model;
        }
        if self.model_number.is_empty() {
            self.model_number = description.model_number;
        }
        if self.serial.is_empty() {
            self.serial = description.serial;
        }
        if self.device_type.is_empty() {
            self.device_type = description.device_type;
        }
        for service in description.services {
            if !self.services.contains(&service) {
                self.services.push(service);
            }
        }
    }
}

#[derive(Default)]
struct Headers {
    location: String,
    server: String,
}

#[derive(Default)]
struct Description {
    friendly_name: String,
    manufacturer: String,
    model: String,
    model_number: String,
    serial: String,
    device_type: String,
    services: Vec<String>,
}

pub fn probe(net: &Cidr, sender: Ipv4Addr) -> Vec<Responder> {
    let mut responders = discover(net, sender);
    let deadline = Instant::now() + FETCH_BUDGET;
    let mut seen = BTreeSet::new();
    let mut fetched = 0;
    for responder in &mut responders {
        if fetched >= MAX_DESCRIPTIONS || Instant::now() >= deadline {
            break;
        }
        if responder.location.is_empty() || !seen.insert(responder.location.clone()) {
            continue;
        }
        fetched += 1;
        if let Some(description) = fetch_description(&responder.location, net, responder.ip) {
            responder.merge_description(description);
        }
    }
    responders
}

fn discover(net: &Cidr, sender: Ipv4Addr) -> Vec<Responder> {
    let socket = match UdpSocket::bind(SocketAddrV4::new(sender, 0)) {
        Ok(socket) => socket,
        Err(_) => return Vec::new(),
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = socket.set_write_timeout(Some(Duration::from_millis(500)));
    let _ = socket.set_multicast_ttl_v4(2);
    let _ = socket.set_multicast_loop_v4(false);
    let request = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 1\r\n",
        "ST: ssdp:all\r\n",
        "USER-AGENT: jsscan-netprobe/0.1\r\n",
        "\r\n"
    );
    let target = SocketAddrV4::new(SSDP_ADDR, SSDP_PORT);
    if socket.send_to(request.as_bytes(), target).is_err() {
        return Vec::new();
    }

    let deadline = Instant::now() + DISCOVERY_WINDOW;
    let mut next_send = Instant::now() + Duration::from_millis(400);
    let mut responders: BTreeMap<Ipv4Addr, Responder> = BTreeMap::new();
    let mut buffer = [0u8; 2048];
    while Instant::now() < deadline {
        if Instant::now() >= next_send {
            let _ = socket.send_to(request.as_bytes(), target);
            next_send += Duration::from_millis(600);
        }
        let (len, from) = match socket.recv_from(&mut buffer) {
            Ok(received) => received,
            Err(error)
                if error.kind() == ErrorKind::WouldBlock || error.kind() == ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        };
        let SocketAddr::V4(from) = from else {
            continue;
        };
        let ip = *from.ip();
        if !net.contains(ip) {
            continue;
        }
        let Some(headers) = parse_headers(&buffer[..len]) else {
            continue;
        };
        if responders.len() >= MAX_RESPONSES && !responders.contains_key(&ip) {
            continue;
        }
        let entry = responders.entry(ip).or_insert_with(|| Responder {
            ip,
            ..Default::default()
        });
        entry.merge_headers(headers);
    }
    responders.into_values().collect()
}

fn parse_headers(raw: &[u8]) -> Option<Headers> {
    let text = String::from_utf8_lossy(raw);
    let mut headers = Headers::default();
    let mut found = false;
    let mut first = true;
    for line in text.lines() {
        let line = line.trim_end_matches('\r').trim();
        if first {
            first = false;
            if !line.starts_with("HTTP/") {
                return None;
            }
            continue;
        }
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match name.trim().to_ascii_lowercase().as_str() {
            "location" => {
                headers.location = value.to_string();
                found = true;
            }
            "server" => {
                headers.server = value.to_string();
                found = true;
            }
            _ => {}
        }
    }
    found.then_some(headers)
}

fn fetch_description(location: &str, net: &Cidr, responder: Ipv4Addr) -> Option<Description> {
    let (address, path) = parse_location(location, net, responder)?;
    let mut stream =
        TcpStream::connect_timeout(&SocketAddr::V4(address), Duration::from_millis(1500)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let host = if address.port() == 80 {
        address.ip().to_string()
    } else {
        format!("{}:{}", address.ip(), address.port())
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: jsscan-netprobe/0.1\r\nAccept: application/xml, text/xml\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;

    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                let room = MAX_BODY.saturating_sub(response.len());
                if room == 0 {
                    break;
                }
                response.extend_from_slice(&chunk[..read.min(room)]);
            }
            Err(error)
                if error.kind() == ErrorKind::WouldBlock || error.kind() == ErrorKind::TimedOut =>
            {
                break;
            }
            Err(_) => break,
        }
    }

    let text = String::from_utf8_lossy(&response);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))?;
    let status = head.lines().next()?.split_whitespace().nth(1)?;
    if status != "200" {
        return None;
    }
    parse_description(body)
}

fn parse_location(
    raw: &str,
    net: &Cidr,
    responder: Ipv4Addr,
) -> Option<(SocketAddrV4, String)> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw.len() > 512
        || raw
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return None;
    }
    if !raw.to_ascii_lowercase().starts_with("http://") {
        return None;
    }
    let rest = &raw[7..];
    if rest.is_empty() || rest.contains('@') || rest.contains('#') {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('[') || authority.contains(']') {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            if host.contains(':') {
                return None;
            }
            (host, port.parse::<u16>().ok()?)
        }
        None => (authority, 80),
    };
    if port == 0 || path.len() > 512 || !path.starts_with('/') {
        return None;
    }
    let ip: Ipv4Addr = host.parse().ok()?;
    if ip != responder || !net.contains(ip) {
        return None;
    }
    Some((SocketAddrV4::new(ip, port), path.to_string()))
}

fn parse_description(xml: &str) -> Option<Description> {
    let description = Description {
        friendly_name: tag_value(xml, "friendlyName").unwrap_or_default(),
        manufacturer: tag_value(xml, "manufacturer").unwrap_or_default(),
        model: tag_value(xml, "modelName").unwrap_or_default(),
        model_number: tag_value(xml, "modelNumber").unwrap_or_default(),
        serial: tag_value(xml, "serialNumber").unwrap_or_default(),
        device_type: tag_value(xml, "deviceType").unwrap_or_default(),
        services: service_types(xml),
    };
    let empty = description.friendly_name.is_empty()
        && description.manufacturer.is_empty()
        && description.model.is_empty()
        && description.model_number.is_empty()
        && description.serial.is_empty()
        && description.device_type.is_empty();
    (!empty).then_some(description)
}

fn tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let value = clean_value(&xml[start..end]);
    (!value.is_empty()).then_some(value)
}

fn service_types(xml: &str) -> Vec<String> {
    let mut services = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<serviceType>") {
        let value_start = start + "<serviceType>".len();
        let Some(end) = rest[value_start..].find("</serviceType>") else {
            break;
        };
        let value = clean_value(&rest[value_start..value_start + end]);
        if !value.is_empty() && !services.contains(&value) {
            services.push(value);
            if services.len() >= MAX_SERVICES {
                break;
            }
        }
        rest = &rest[value_start + end + "</serviceType>".len()..];
    }
    services
}

fn clean_value(raw: &str) -> String {
    let raw = raw.trim();
    let raw = raw
        .strip_prefix("<![CDATA[")
        .and_then(|value| value.strip_suffix("]]>"))
        .unwrap_or(raw);
    let decoded = decode_entities(raw);
    let mut out = String::new();
    let mut spaced = false;
    for character in decoded.chars() {
        if character.is_control() || character.is_whitespace() || character == ',' {
            spaced = true;
            continue;
        }
        if character == '<' || character == '>' {
            spaced = true;
            continue;
        }
        if spaced && !out.is_empty() {
            out.push(' ');
        }
        spaced = false;
        out.push(character);
        if out.chars().count() >= MAX_VALUE {
            break;
        }
    }
    out.trim().to_string()
}

fn decode_entities(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        let tail = &rest[index..];
        let Some(end) = tail.find(';') else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let entity = &tail[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => entity[1..]
                .parse::<u32>()
                .ok()
                .and_then(char::from_u32),
            _ => None,
        };
        match decoded {
            Some(character) => {
                out.push(character);
                rest = &tail[end + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

pub fn facts(responder: &Responder) -> Vec<String> {
    let mut facts = Vec::new();
    for (key, value) in [
        ("manufacturer", responder.manufacturer.as_str()),
        ("model", responder.model.as_str()),
        ("model_number", responder.model_number.as_str()),
        ("friendly_name", responder.friendly_name.as_str()),
        ("device_type", responder.device_type.as_str()),
        ("serial", responder.serial.as_str()),
        ("server", responder.server.as_str()),
    ] {
        let value = clean_value(value);
        if !value.is_empty() {
            facts.push(format!("ssdp:{key}={value}"));
        }
    }
    for service in responder.services.iter().take(MAX_SERVICES) {
        let value = clean_value(service);
        if !value.is_empty() {
            facts.push(format!("ssdp:service={value}"));
        }
    }
    facts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scanned() -> Cidr {
        Cidr::parse("192.168.1.0/24").expect("test CIDR")
    }

    #[test]
    fn reads_the_upnp_description_fields() {
        let xml = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Home Router &amp; AP</friendlyName>
    <manufacturer>ACME, Inc.</manufacturer>
    <modelName>RT-9000</modelName>
    <modelNumber>v2</modelNumber>
    <serialNumber>SN123</serialNumber>
    <serviceList>
      <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType></service>
      <service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType></service>
    </serviceList>
  </device>
</root>"#;
        let description = parse_description(xml).expect("description");
        assert_eq!(description.friendly_name, "Home Router & AP");
        assert_eq!(description.manufacturer, "ACME Inc.");
        assert_eq!(description.model, "RT-9000");
        assert_eq!(description.model_number, "v2");
        assert_eq!(description.serial, "SN123");
        assert_eq!(
            description.device_type,
            "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
        );
        assert_eq!(description.services.len(), 2);
    }

    #[test]
    fn location_must_be_http_on_the_responder_inside_the_scan() {
        let net = scanned();
        let responder = Ipv4Addr::new(192, 168, 1, 10);
        assert!(parse_location(
            "http://192.168.1.10:49152/desc.xml",
            &net,
            responder
        )
        .is_some());
        assert!(parse_location("http://192.168.1.11/desc.xml", &net, responder).is_none());
        assert!(parse_location("http://example.com/desc.xml", &net, responder).is_none());
        assert!(parse_location("https://192.168.1.10/desc.xml", &net, responder).is_none());
        assert!(parse_location("http://user@192.168.1.10/desc.xml", &net, responder).is_none());
        assert!(parse_location("http://192.168.1.10:0/desc.xml", &net, responder).is_none());
    }

    #[test]
    fn headers_are_case_insensitive() {
        let raw = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.10/desc.xml\r\nserver: Linux UPnP/1.0\r\n\r\n";
        let headers = parse_headers(raw).expect("headers");
        assert_eq!(headers.location, "http://192.168.1.10/desc.xml");
        assert_eq!(headers.server, "Linux UPnP/1.0");
    }

    #[test]
    fn facts_stay_single_line_and_comma_free() {
        let responder = Responder {
            ip: Ipv4Addr::new(192, 168, 1, 10),
            manufacturer: "ACME, Inc.".into(),
            friendly_name: "Living\nRoom".into(),
            ..Default::default()
        };
        let facts = facts(&responder);
        assert!(facts.iter().any(|fact| fact == "ssdp:manufacturer=ACME Inc."));
        assert!(facts
            .iter()
            .any(|fact| fact == "ssdp:friendly_name=Living Room"));
        assert!(facts.iter().all(|fact| !fact.contains(',')));
    }
}
