//! Finding the machine that serves ollama.
//!
//! Ported from `internal/pimodel/discovery.go`. Inside WSL the models are served
//! by the Windows host, so `localhost` is the wrong address: the recorded host
//! comes first, then the loopback, the nameserver and the default gateway.

use std::path::Path;

use anyhow::{anyhow, Result};

use crate::models::Fetcher;

pub const HOST_FILE: &str = "/tmp/opencode/ollama_host.txt";

const NO_OLLAMA: &str =
    "no ollama answered on the loopback, the WSL nameserver or the default gateway";

/// The addresses worth probing, best first, deduplicated.
pub fn ollama_candidates() -> Vec<String> {
    candidates_from(Some(Path::new(HOST_FILE)))
}

fn candidates_from(recording: Option<&Path>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |host: String| {
        let host = host.trim().to_string();
        if !host.is_empty() && !out.contains(&host) {
            out.push(host);
        }
    };

    if let Some(recording) = recording {
        if let Ok(raw) = std::fs::read_to_string(recording) {
            add(raw);
        }
    }
    add("127.0.0.1".to_string());
    add(nameserver_host());
    add(default_gateway());
    out
}

/// The first candidate that answers ollama's version endpoint.
pub fn find_ollama_host(fetch: &Fetcher<'_>) -> Result<String> {
    for host in ollama_candidates() {
        let url = format!("http://{host}:11434/api/version");
        if let Ok((200, _)) = fetch(&url, &[]) {
            return Ok(host);
        }
    }
    Err(anyhow!(NO_OLLAMA))
}

/// The WSL nameserver, which is the Windows host on a default WSL2 NAT setup.
fn nameserver_host() -> String {
    let Ok(raw) = std::fs::read_to_string("/etc/resolv.conf") else {
        return String::new();
    };
    for line in raw.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            if let Some(host) = rest.split_whitespace().next() {
                return host.to_string();
            }
        }
    }
    String::new()
}

/// The default route's gateway, which is the Windows host when the nameserver is not.
fn default_gateway() -> String {
    let Ok(raw) = std::fs::read_to_string("/proc/net/route") else {
        return String::new();
    };
    for line in raw.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        if fields[1] == "00000000" {
            let ip = hex_to_ipv4(fields[2]);
            if !ip.is_empty() {
                return ip;
            }
        }
    }
    String::new()
}

/// `/proc/net/route` stores the address little-endian in hex.
fn hex_to_ipv4(raw: &str) -> String {
    if raw.len() != 8 {
        return String::new();
    }
    let mut octets = [0u8; 4];
    for (index, octet) in octets.iter_mut().enumerate() {
        let start = 6 - 2 * index;
        let part = &raw[start..start + 2];
        match u8::from_str_radix(part, 16) {
            Ok(value) => *octet = value,
            Err(_) => return String::new(),
        }
    }
    format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gateway_hex_is_read_little_endian() {
        assert_eq!(hex_to_ipv4("0100A8C0"), "192.168.0.1");
        assert_eq!(hex_to_ipv4("00000000"), "0.0.0.0");
        assert_eq!(hex_to_ipv4("nothex"), "");
        assert_eq!(hex_to_ipv4("0100A8"), "");
    }

    #[test]
    fn loopback_is_always_a_candidate() {
        let candidates = ollama_candidates();
        assert!(candidates.contains(&"127.0.0.1".to_string()));
    }

    #[test]
    fn a_recording_file_is_tried_first() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let path = dir.path().join("ollama_host.txt");
        std::fs::write(&path, "172.25.208.1\n").expect("write");
        let candidates = candidates_from(Some(&path));
        assert_eq!(candidates.first().map(String::as_str), Some("172.25.208.1"));
    }

    #[test]
    fn the_first_answering_host_wins() {
        let fetch = |url: &str, _: &[(&str, &str)]| -> Result<(u16, Vec<u8>), String> {
            if url.contains("127.0.0.1") {
                Ok((200, Vec::new()))
            } else {
                Err("refused".to_string())
            }
        };
        assert_eq!(find_ollama_host(&fetch).expect("host"), "127.0.0.1");
    }
}
