//! The VAPT engagement scope: what a check is allowed to touch.
//!
//! The scope decision used to be implicit — the engagement's CIDR plus the hosts
//! discovery happened to find. That cannot be audited, narrowed, or shown in a
//! report. An engagement now carries a normalized scope spec as JSON:
//!
//! ```json
//! {"cidrs":["192.168.1.0/24"],"hosts":["192.168.1.10"],"excluded":["192.168.1.20"]}
//! ```
//!
//! An IP is in scope when it is in `hosts` or inside one of `cidrs`, and not in
//! `excluded`. Exclusions win over inclusions. An empty scope means "the
//! engagement CIDR", so an engagement created before scopes existed behaves
//! exactly as it did.
//!
//! The operator-facing "scope file" is the JSON body of `POST .../scope`, or the
//! plain text format `scope_import` already parses (`!` lines are exclusions),
//! so a scope file can be pasted directly.

use std::net::Ipv4Addr;

use jsscan_core::timeutil::now_rfc3339_nano;
use jsscan_store::engagements::{AuditEvent, EngagementCheck, Hypothesis};
use serde_json::{json, Value};

use crate::scope_import::parse_scope_text;

/// The actor name recorded when a request did not say who authorized it. There
/// is no user identity in this server, so the name is a recording, not a claim.
pub const DEFAULT_ACTOR: &str = "operator";

/// The most scope entries one engagement may carry. A scope is a decision, not
/// a host list; hundreds of entries means the file was pasted by accident.
pub const MAX_SCOPE_ENTRIES: usize = 256;

/// A validated, normalized scope spec.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeSpec {
    pub cidrs: Vec<String>,
    pub hosts: Vec<String>,
    pub excluded: Vec<String>,
}

/// Parse the request body of `POST .../scope` (or the `scope` value inside the
/// authorization body) into a validated, normalized spec.
///
/// Accepts the JSON object `{"cidrs":[],"hosts":[],"excluded":[]}` and the plain
/// scope-file text. CIDRs go through the same private-only validation the run
/// endpoint uses; hosts must be IPv4 addresses. Entries are deduped and sorted.
pub fn parse_scope_body(body: &Value) -> Result<ScopeSpec, String> {
    if let Some(text) = body.as_str() {
        return parse_scope_text_body(text);
    }
    if !body.is_object() {
        return Err("scope must be a JSON object or scope-file text".to_string());
    }
    let cidrs = string_list(body, "cidrs")?;
    let hosts = string_list(body, "hosts")?;
    let excluded = string_list(body, "excluded")?;
    normalize(cidrs, hosts, excluded)
}

/// Parse a scope file in the plain text format: a `!` line (or an
/// `out of scope:` line) is an exclusion, every other line is in scope. A line
/// containing `/` is a CIDR; anything else is a host.
fn parse_scope_text_body(text: &str) -> Result<ScopeSpec, String> {
    let parsed = parse_scope_text(text);
    if parsed.in_scope.is_empty() && parsed.excluded.is_empty() {
        return Err("the scope file has no entries".to_string());
    }
    let mut cidrs = Vec::new();
    let mut hosts = Vec::new();
    for line in parsed.in_scope {
        if line.contains('/') {
            cidrs.push(line);
        } else {
            hosts.push(line);
        }
    }
    normalize(cidrs, hosts, parsed.excluded)
}

fn string_list(body: &Value, key: &str) -> Result<Vec<String>, String> {
    let Some(value) = body.get(key) else {
        return Ok(Vec::new());
    };
    let Some(list) = value.as_array() else {
        return Err(format!("scope field {key:?} must be an array of strings"));
    };
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let Some(entry) = item.as_str() else {
            return Err(format!("scope field {key:?} must be an array of strings"));
        };
        let entry = entry.trim();
        if !entry.is_empty() {
            out.push(entry.to_string());
        }
    }
    Ok(out)
}

/// Validate and normalize. CIDRs are masked to their network address; hosts are
/// canonicalized dotted quads; everything is deduped and sorted.
fn normalize(
    cidrs: Vec<String>,
    hosts: Vec<String>,
    excluded: Vec<String>,
) -> Result<ScopeSpec, String> {
    let total = cidrs.len() + hosts.len() + excluded.len();
    if total > MAX_SCOPE_ENTRIES {
        return Err(format!(
            "scope has {total} entries; at most {MAX_SCOPE_ENTRIES} are allowed"
        ));
    }
    let mut normalized_cidrs = Vec::new();
    for raw in &cidrs {
        match jsscan_netvapt::validate_cidr(raw) {
            Ok(cidr) => normalized_cidrs.push(cidr.to_string()),
            Err(error) => return Err(format!("scope cidr {raw:?}: {error}")),
        }
    }
    let mut normalized_hosts = Vec::new();
    for raw in &hosts {
        match host_addr(raw) {
            Some(address) => normalized_hosts.push(address.to_string()),
            None => return Err(format!("scope host {raw:?} is not an IPv4 address")),
        }
    }
    let mut normalized_excluded = Vec::new();
    for raw in &excluded {
        // An exclusion may name a host or a network.
        if raw.contains('/') {
            match jsscan_netvapt::validate_cidr(raw) {
                Ok(cidr) => normalized_excluded.push(cidr.to_string()),
                Err(error) => return Err(format!("scope exclusion {raw:?}: {error}")),
            }
        } else {
            match host_addr(raw) {
                Some(address) => normalized_excluded.push(address.to_string()),
                None => {
                    return Err(format!(
                        "scope exclusion {raw:?} is not an IPv4 address or CIDR"
                    ))
                }
            }
        }
    }
    normalized_cidrs.sort();
    normalized_cidrs.dedup();
    normalized_hosts.sort();
    normalized_hosts.dedup();
    normalized_excluded.sort();
    normalized_excluded.dedup();
    Ok(ScopeSpec {
        cidrs: normalized_cidrs,
        hosts: normalized_hosts,
        excluded: normalized_excluded,
    })
}

fn host_addr(raw: &str) -> Option<Ipv4Addr> {
    raw.trim().parse::<Ipv4Addr>().ok()
}

/// The stored JSON form of a spec.
pub fn scope_json(spec: &ScopeSpec) -> String {
    json!({
        "cidrs": spec.cidrs,
        "hosts": spec.hosts,
        "excluded": spec.excluded,
    })
    .to_string()
}

/// Read back a stored scope. An empty or unparseable value is an empty spec,
/// which means "the engagement CIDR" — the historical behavior.
pub fn load_scope(scope_json: &str) -> ScopeSpec {
    if scope_json.trim().is_empty() {
        return ScopeSpec::default();
    }
    let Ok(value) = serde_json::from_str::<Value>(scope_json) else {
        return ScopeSpec::default();
    };
    let list = |key: &str| -> Vec<String> {
        value
            .get(key)
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    ScopeSpec {
        cidrs: list("cidrs"),
        hosts: list("hosts"),
        excluded: list("excluded"),
    }
}

/// Whether `ip` may be touched under this scope. `fallback_cidr` is the
/// engagement CIDR, used when the scope carries no cidrs or hosts of its own.
/// Fails closed: an unparseable candidate IP is out of scope.
pub fn ip_in_scope(scope: &ScopeSpec, fallback_cidr: &str, ip: &str) -> bool {
    let Some(address) = host_addr(ip) else {
        return false;
    };
    if scope_matches(&scope.excluded, address) {
        return false;
    }
    if scope_matches(&scope.hosts, address) {
        return true;
    }
    if !scope.cidrs.is_empty() {
        return scope_matches(&scope.cidrs, address);
    }
    match jsscan_netvapt::validate_cidr(fallback_cidr) {
        Ok(cidr) => cidr.contains(address.octets()),
        Err(_) => false,
    }
}

/// Whether `address` is named by `entries`: an exact host, or inside an entry
/// that is a CIDR.
fn scope_matches(entries: &[String], address: Ipv4Addr) -> bool {
    for entry in entries {
        if let Some(host) = host_addr(entry) {
            if host == address {
                return true;
            }
            continue;
        }
        if let Ok(cidr) = jsscan_netvapt::validate_cidr(entry) {
            if cidr.contains(address.octets()) {
                return true;
            }
        }
    }
    false
}

/// The actor a request names, or the default recording.
pub fn actor_of(body: &Value) -> String {
    body["authorized_by"]
        .as_str()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(DEFAULT_ACTOR)
        .to_string()
}

fn new_event_id() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok()
    {
        return bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let seed = format!("{nanos}-{}", std::process::id());
    for (index, byte) in seed.bytes().enumerate() {
        bytes[index % 16] ^= byte;
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The audit event for a check that ran: who, against what, and the verdict.
pub fn executed_event(engagement_id: &str, check: &EngagementCheck, verdict: &str) -> AuditEvent {
    AuditEvent {
        id: new_event_id(),
        engagement_id: engagement_id.to_string(),
        kind: "check_executed".to_string(),
        actor: if check.actor.is_empty() {
            DEFAULT_ACTOR.to_string()
        } else {
            check.actor.clone()
        },
        detail_json: json!({
            "check_id": check.id,
            "hypothesis_id": check.hypothesis_id,
            "host": check.host,
            "action": check.action,
            "status": check.status,
            "verdict": verdict,
            "command": check.command,
            "error": check.error,
        })
        .to_string(),
        created_at: now_rfc3339_nano(),
    }
}

/// The audit event for a check that was refused. A refusal is audit-relevant:
/// it is the moment the gate said no.
pub fn refusal_event(engagement_id: &str, hypothesis: &Hypothesis, reason: &str) -> AuditEvent {
    AuditEvent {
        id: new_event_id(),
        engagement_id: engagement_id.to_string(),
        kind: "check_refused".to_string(),
        actor: DEFAULT_ACTOR.to_string(),
        detail_json: json!({
            "hypothesis_id": hypothesis.id,
            "host": hypothesis.host,
            "check_id": hypothesis.check_id,
            "reason": reason,
        })
        .to_string(),
        created_at: now_rfc3339_nano(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_empty_scope_means_the_engagement_cidr() {
        let scope = ScopeSpec::default();
        assert!(ip_in_scope(&scope, "192.168.1.0/24", "192.168.1.10"));
        assert!(!ip_in_scope(&scope, "192.168.1.0/24", "192.168.2.10"));
    }

    #[test]
    fn an_excluded_host_wins_over_an_included_cidr() {
        let scope = ScopeSpec {
            cidrs: vec!["192.168.1.0/24".to_string()],
            hosts: Vec::new(),
            excluded: vec!["192.168.1.10".to_string()],
        };
        assert!(!ip_in_scope(&scope, "192.168.2.0/24", "192.168.1.10"));
        assert!(ip_in_scope(&scope, "192.168.2.0/24", "192.168.1.11"));
    }

    #[test]
    fn an_excluded_cidr_removes_its_whole_range() {
        let scope = ScopeSpec {
            cidrs: vec!["192.168.1.0/24".to_string()],
            hosts: Vec::new(),
            excluded: vec!["192.168.1.0/25".to_string()],
        };
        assert!(!ip_in_scope(&scope, "", "192.168.1.5"));
        assert!(ip_in_scope(&scope, "", "192.168.1.200"));
    }

    #[test]
    fn an_exact_host_is_in_scope_without_a_cidr() {
        let scope = ScopeSpec {
            cidrs: Vec::new(),
            hosts: vec!["192.168.1.10".to_string()],
            excluded: Vec::new(),
        };
        assert!(ip_in_scope(&scope, "192.168.2.0/24", "192.168.1.10"));
        assert!(!ip_in_scope(&scope, "192.168.2.0/24", "192.168.1.11"));
    }

    #[test]
    fn an_unparseable_candidate_fails_closed() {
        let scope = ScopeSpec::default();
        assert!(!ip_in_scope(&scope, "192.168.1.0/24", "not-an-ip"));
        assert!(!ip_in_scope(&scope, "not-a-cidr", "192.168.1.10"));
    }

    #[test]
    fn the_json_body_is_validated_and_normalized() {
        let spec = parse_scope_body(&json!({
            "cidrs": ["192.168.1.77/24", "192.168.1.77/24"],
            "hosts": ["192.168.1.10", "192.168.1.10"],
            "excluded": ["192.168.1.20"],
        }))
        .expect("valid");
        assert_eq!(spec.cidrs, vec!["192.168.1.0/24"]);
        assert_eq!(spec.hosts, vec!["192.168.1.10"]);
        assert_eq!(spec.excluded, vec!["192.168.1.20"]);
    }

    #[test]
    fn a_public_cidr_is_refused_by_the_same_rule_the_run_endpoint_uses() {
        let error = parse_scope_body(&json!({ "cidrs": ["8.8.8.0/24"] })).expect_err("public");
        assert!(error.contains("8.8.8.0/24"), "{error}");
    }

    #[test]
    fn a_bad_host_names_the_entry() {
        let error = parse_scope_body(&json!({ "hosts": ["printer.local"] })).expect_err("host");
        assert!(error.contains("printer.local"), "{error}");
    }

    #[test]
    fn the_scope_file_format_reads_bangs_as_exclusions() {
        let spec = parse_scope_body(&Value::String(
            "192.168.1.0/24\n192.168.1.10\n!192.168.1.20\n# comment\n".to_string(),
        ))
        .expect("text");
        assert_eq!(spec.cidrs, vec!["192.168.1.0/24"]);
        assert_eq!(spec.hosts, vec!["192.168.1.10"]);
        assert_eq!(spec.excluded, vec!["192.168.1.20"]);
    }

    #[test]
    fn the_stored_form_round_trips() {
        let spec = ScopeSpec {
            cidrs: vec!["192.168.1.0/24".to_string()],
            hosts: vec!["192.168.1.10".to_string()],
            excluded: vec!["192.168.1.20".to_string()],
        };
        assert_eq!(load_scope(&scope_json(&spec)), spec);
        assert_eq!(load_scope(""), ScopeSpec::default());
        assert_eq!(load_scope("not json"), ScopeSpec::default());
    }
}
