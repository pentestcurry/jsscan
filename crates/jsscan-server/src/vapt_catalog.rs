//! Service metadata from nmap's own databases, not a hand-maintained port list.
//!
//! `nmap-services` maps a port to the service name nmap uses, and `script.db`
//! lists the NSE scripts and their categories. The assistant reads both so a
//! newly discovered port gets the same treatment as a well-known one, and the
//! only scripts it proposes are in nmap's `safe` category.

use std::collections::HashMap;
use std::sync::OnceLock;

struct Catalog {
    services: HashMap<i32, String>,
    safe_scripts: Vec<String>,
}

fn read_first(env: &str, paths: &[&str]) -> Option<String> {
    if let Ok(path) = std::env::var(env) {
        if let Ok(text) = std::fs::read_to_string(path) {
            return Some(text);
        }
    }
    paths
        .iter()
        .find_map(|path| std::fs::read_to_string(path).ok())
}

fn load() -> Catalog {
    let services = read_first(
        "JSSCAN_NMAP_SERVICES",
        &[
            "/usr/share/nmap/nmap-services",
            "/usr/local/share/nmap/nmap-services",
        ],
    )
    .map(|text| parse_services(&text))
    .unwrap_or_default();
    let safe_scripts = read_first(
        "JSSCAN_NMAP_SCRIPT_DB",
        &[
            "/usr/share/nmap/scripts/script.db",
            "/usr/local/share/nmap/scripts/script.db",
        ],
    )
    .map(|text| parse_safe_scripts(&text))
    .unwrap_or_default();
    Catalog {
        services,
        safe_scripts,
    }
}

fn parse_services(text: &str) -> HashMap<i32, String> {
    let mut services = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else {
            continue;
        };
        let Some(port_proto) = fields.next() else {
            continue;
        };
        let Some((port, proto)) = port_proto.split_once('/') else {
            continue;
        };
        if proto != "tcp" {
            continue;
        }
        let Ok(port) = port.parse::<i32>() else {
            continue;
        };
        services.entry(port).or_insert_with(|| name.to_string());
    }
    services
}

fn parse_safe_scripts(text: &str) -> Vec<String> {
    let mut scripts = Vec::new();
    for line in text.lines() {
        if !line.contains("filename = \"") || !line.contains("\"safe\"") {
            continue;
        }
        let Some(file) = line
            .split("filename = \"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
        else {
            continue;
        };
        scripts.push(file.strip_suffix(".nse").unwrap_or(file).to_string());
    }
    scripts.sort();
    scripts.dedup();
    scripts
}

fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(load)
}

/// nmap's canonical TCP service name for `port`, when its database has one.
pub fn service_for_port(port: i32) -> Option<String> {
    catalog().services.get(&port).cloned()
}

/// Safe NSE scripts whose names line up with `service` (for example `msrpc`
/// selects `msrpc-*`). An empty list means the generic safe set is the useful
/// fallback; the caller still has nmap's portrules to decide relevance.
pub fn safe_scripts_for(service: &str) -> Vec<String> {
    let service = service.trim().to_ascii_lowercase();
    if service.is_empty() || service == "unknown" {
        return Vec::new();
    }
    let prefix = service.split(['-', '/']).next().unwrap_or("");
    if prefix.is_empty() {
        return Vec::new();
    }
    let dash = format!("{prefix}-");
    let mut scripts: Vec<String> = catalog()
        .safe_scripts
        .iter()
        .filter(|script| **script == service || script.starts_with(&dash))
        .cloned()
        .collect();
    scripts.truncate(8);
    scripts
}
