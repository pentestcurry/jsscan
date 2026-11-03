//! Runtime approach catalog for the VAPT assistant.
//!
//! The catalog lives in `data/vapt/approaches.json` (or the path in
//! `JSSCAN_VAPT_APPROACHES`) and is loaded on every analysis. Adding an
//! approach is a data edit, not a Rust change. A missing or invalid file
//! leaves only the generic safe-service fallback, never a silently wrong rule.

use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Tool {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub script: String,
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub payload: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Approach {
    pub id: String,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub ports: Vec<i32>,
    #[serde(default)]
    pub states: Vec<String>,
    #[serde(default)]
    pub products: Vec<String>,
    #[serde(default)]
    pub versions: Vec<String>,
    #[serde(default)]
    pub cpes: Vec<String>,
    #[serde(default)]
    pub claim: String,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub check: String,
    /// Ordered alternatives. The first tool that produces output wins.
    #[serde(default)]
    pub tools: Vec<Tool>,
}

#[derive(Debug, Deserialize)]
struct Catalog {
    #[allow(dead_code)]
    #[serde(default)]
    version: u32,
    #[serde(default)]
    approaches: Vec<Approach>,
}

fn clean(mut approach: Approach) -> Option<Approach> {
    approach.id = approach.id.trim().to_string();
    approach.claim = approach.claim.trim().to_string();
    approach.rationale = approach.rationale.trim().to_string();
    approach.check = approach.check.trim().to_string();
    for tool in &mut approach.tools {
        tool.kind = tool.kind.trim().to_ascii_lowercase();
        tool.script = tool.script.trim().to_string();
        tool.scheme = tool.scheme.trim().to_ascii_lowercase();
        tool.path = tool.path.trim().to_string();
    }
    approach.tools.retain(|tool| !tool.kind.is_empty());
    approach.services = approach
        .services
        .into_iter()
        .map(|service| service.trim().to_ascii_lowercase())
        .filter(|service| !service.is_empty())
        .collect();
    approach.states = approach
        .states
        .into_iter()
        .map(|state| state.trim().to_ascii_lowercase())
        .filter(|state| !state.is_empty())
        .collect();
    approach.products = approach
        .products
        .into_iter()
        .map(|product| product.trim().to_ascii_lowercase())
        .filter(|product| !product.is_empty())
        .collect();
    approach.versions = approach
        .versions
        .into_iter()
        .map(|version| version.trim().to_ascii_lowercase())
        .filter(|version| !version.is_empty())
        .collect();
    approach.cpes = approach
        .cpes
        .into_iter()
        .map(|cpe| cpe.trim().to_ascii_lowercase())
        .filter(|cpe| !cpe.is_empty())
        .collect();
    approach.ports.retain(|port| (1..=65535).contains(port));
    if approach.confidence.is_empty() {
        approach.confidence = "medium".to_string();
    }
    if approach.severity.is_empty() {
        approach.severity = "info".to_string();
    }
    let has_match = !approach.services.is_empty()
        || !approach.ports.is_empty()
        || !approach.products.is_empty()
        || !approach.versions.is_empty()
        || !approach.cpes.is_empty();
    if approach.id.is_empty()
        || !has_match
        || approach.claim.is_empty()
        || approach.check.is_empty()
    {
        return None;
    }
    Some(approach)
}

fn parse_counted(text: &str) -> Result<(Vec<Approach>, usize), String> {
    let catalog: Catalog = serde_json::from_str(text).map_err(|error| error.to_string())?;
    let total = catalog.approaches.len();
    Ok((
        catalog.approaches.into_iter().filter_map(clean).collect(),
        total,
    ))
}

#[cfg(test)]
fn parse(text: &str) -> Result<Vec<Approach>, String> {
    parse_counted(text).map(|(approaches, _)| approaches)
}

/// Tool kinds implemented by `run_tool`. A catalog typo is reported at load
/// time instead of only when its check runs.
const TOOL_KINDS: &[&str] = &[
    "nmap-script",
    "nmap-service",
    "tcp-banner",
    "tcp-probe",
    "http-get",
    "openssl",
    "smbclient",
    "smb-evidence",
    "impacket-rpcdump",
    "showmount",
    "udp-ntp",
    "udp-snmp",
];

fn unknown_tool_kind(approaches: &[Approach]) -> Option<&str> {
    approaches
        .iter()
        .flat_map(|approach| &approach.tools)
        .map(|tool| tool.kind.as_str())
        .find(|kind| !TOOL_KINDS.contains(kind))
}

fn duplicate_id(approaches: &[Approach]) -> Option<&str> {
    let mut seen = std::collections::HashSet::new();
    approaches
        .iter()
        .map(|approach| approach.id.as_str())
        .find(|id| !seen.insert(*id))
}

fn warn_once(message: &str) {
    static WARNED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if WARNED.set(()).is_ok() {
        eprintln!("{message}");
    }
}

/// Catalog path from the environment, defaulting to the shipped file.
fn catalog_path() -> String {
    std::env::var("JSSCAN_VAPT_APPROACHES")
        .unwrap_or_else(|_| "data/vapt/approaches.json".to_string())
}

/// Health view for the runtime catalog: path, validity and what was skipped.
pub fn health() -> serde_json::Value {
    let path = catalog_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            return serde_json::json!({
                "path": path,
                "present": false,
                "valid": false,
                "error": error.to_string(),
                "approaches": 0,
            });
        }
    };
    match parse_counted(&text) {
        Ok((approaches, total)) => serde_json::json!({
            "path": path,
            "present": true,
            "valid": true,
            "approaches": approaches.len(),
            "skipped": total - approaches.len(),
            "unknown_tool_kind": unknown_tool_kind(&approaches),
            "duplicate_id": duplicate_id(&approaches),
        }),
        Err(error) => serde_json::json!({
            "path": path,
            "present": true,
            "valid": false,
            "error": error,
            "approaches": 0,
        }),
    }
}

/// Load the runtime catalog. An unreadable or malformed file returns no
/// approaches; the generic `service-exposed` fallback still covers every port.
/// The first failure is logged so the operator knows why only generic checks
/// ran, instead of the catalog silently disappearing.
pub fn load() -> Vec<Approach> {
    let path = catalog_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            warn_once(&format!(
                "vapt catalog {path} unreadable ({error}); generic safe checks only"
            ));
            return Vec::new();
        }
    };
    match parse_counted(&text) {
        Ok((approaches, total)) => {
            if approaches.len() < total {
                warn_once(&format!(
                    "vapt catalog {path} skipped {} malformed entr{}",
                    total - approaches.len(),
                    if total - approaches.len() == 1 {
                        "y"
                    } else {
                        "ies"
                    }
                ));
            }
            if let Some(kind) = unknown_tool_kind(&approaches) {
                warn_once(&format!(
                    "vapt catalog {path} has unsupported tool kind {kind}"
                ));
            }
            if let Some(id) = duplicate_id(&approaches) {
                warn_once(&format!(
                    "vapt catalog {path} has duplicate approach id {id}"
                ));
            }
            approaches
        }
        Err(error) => {
            warn_once(&format!(
                "vapt catalog {path} invalid ({error}); generic safe checks only"
            ));
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_catalog_parses() {
        let approaches =
            parse(include_str!("../../../data/vapt/approaches.json")).expect("shipped catalog");
        assert!(approaches.len() >= 18, "the high-value rules are present");
        let smb = approaches
            .iter()
            .find(|approach| approach.id == "smb-signing")
            .expect("smb-signing");
        assert!(smb.services.contains(&"microsoft-ds".to_string()));
        assert!(approaches.iter().all(|approach| !approach.check.is_empty()));
        assert!(
            approaches.iter().all(|approach| !approach.tools.is_empty()),
            "every approach must have a catalog tool chain"
        );
        let vmware = approaches
            .iter()
            .find(|approach| approach.id == "vmware-auth-exposed")
            .expect("vmware");
        assert_eq!(vmware.tools.len(), 2);
        assert_eq!(vmware.tools[1].kind, "tcp-banner");
    }

    #[test]
    fn malformed_entries_are_skipped_not_guessed() {
        let approaches = parse(
            r#"{"version":1,"approaches":[
                {"id":"","services":["ssh"],"claim":"x","check":"x"},
                {"id":"ssh","services":[],"claim":"x","check":"x"},
                {"id":"ssh","services":["ssh"],"claim":"x","check":"nmap {ip}"},
                {"id":"bad","services":["ssh"],"claim":"x"},
                {"id":"product","products":["VMware Authentication Daemon"],"claim":"x","check":"nmap {ip}"}
            ]}"#,
        )
        .expect("parse");
        assert_eq!(approaches.len(), 2);
        assert_eq!(approaches[0].id, "ssh");
        assert_eq!(approaches[0].confidence, "medium");
        assert_eq!(approaches[0].severity, "info");
        assert_eq!(approaches[1].id, "product");
        assert_eq!(approaches[1].products, vec!["vmware authentication daemon"]);
        let (kept, total) = parse_counted(
            r#"{"version":1,"approaches":[
                {"id":"","services":["ssh"],"claim":"x","check":"x"},
                {"id":"ssh","services":["ssh"],"claim":"x","check":"nmap {ip}"}
            ]}"#,
        )
        .expect("parse");
        assert_eq!(kept.len(), 1);
        assert_eq!(total, 2, "the loader can report skipped entries");
    }

    #[test]
    fn unsupported_tool_kinds_are_detected() {
        let shipped =
            parse(include_str!("../../../data/vapt/approaches.json")).expect("shipped catalog");
        assert_eq!(unknown_tool_kind(&shipped), None);

        let typo = parse(
            r#"{"approaches":[{"id":"ssh","services":["ssh"],"claim":"x","check":"x",
                "tools":[{"kind":"nmap-scritp"}]}]}"#,
        )
        .expect("parse");
        assert_eq!(unknown_tool_kind(&typo), Some("nmap-scritp"));
    }

    #[test]
    fn duplicate_approach_ids_are_detected() {
        let shipped =
            parse(include_str!("../../../data/vapt/approaches.json")).expect("shipped catalog");
        assert_eq!(duplicate_id(&shipped), None);

        let duplicate = parse(
            r#"{"approaches":[
                {"id":"ssh","services":["ssh"],"claim":"x","check":"x","tools":[{"kind":"tcp-banner"}]},
                {"id":"ssh","services":["ssh"],"claim":"y","check":"y","tools":[{"kind":"tcp-banner"}]}
            ]}"#,
        )
        .expect("parse");
        assert_eq!(duplicate_id(&duplicate), Some("ssh"));
    }
}
