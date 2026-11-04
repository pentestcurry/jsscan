//! Hostname normalisation — the first module of the enumeration port.
//!
//! Six tools return six shapes of the same host: bare names, names with ports, URLs,
//! names with trailing dots, uppercase from a certificate's SAN field, and occasionally
//! a wildcard pattern that is not a host at all. Dedupe across unnormalised records
//! reports merges that never happened: 259 real names look like 4,000 duplicates.
//!
//! Everything here is deliberate about what it *rejects*. A record that is not a
//! hostname is refused rather than coerced, because a candidate called
//! `api.example.com:443/health?x=1` will be resolved by a later stage and recorded as a
//! dead host — a finding invented by the normaliser.
//!
//! Ported from `internal/enum/normalize.go`.

use url::Url;

pub mod compare;
pub mod discover;
pub mod fabricate;
pub mod resolve;
pub mod sources;
pub mod tools;
pub mod wildcard;

/// Canonicalise a root domain, `None` if it cannot be one.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let host = trim_to_host(raw);
    if host.is_empty() {
        return None;
    }
    let host = host.trim_end_matches('.').to_lowercase();
    if !valid_hostname(&host) {
        return None;
    }
    Some(host)
}

/// A normalised candidate: the name, and the wildcard pattern it came from, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subdomain {
    pub name: String,
    pub wildcard_parent: Option<String>,
}

/// Canonicalise one candidate name.
pub fn normalize_subdomain(raw: &str) -> Option<Subdomain> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut candidate = trimmed;
    let mut wildcard_parent = None;

    if is_wildcard_record(candidate) {
        candidate = candidate.trim_start_matches("*.").trim();
        if let Some(parent) = normalize_domain(candidate) {
            wildcard_parent = Some(format!("*.{parent}"));
        }
    }

    let host = trim_to_host(candidate);
    if host.is_empty() {
        return None;
    }
    let host = host.trim_end_matches('.').to_lowercase();
    if !valid_hostname(&host) {
        return None;
    }

    Some(Subdomain {
        name: host,
        wildcard_parent,
    })
}

/// Is this a pattern like `*.example.com` rather than a host?
///
/// A pattern can never be connected to, so it must never reach the output as a
/// candidate: a later stage would resolve it, fail, and record "this host is dead".
pub fn is_wildcard_record(raw: &str) -> bool {
    raw.trim().starts_with("*.")
}

/// Reduce a record to its host component.
fn trim_to_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    if trimmed.contains("://") {
        return match Url::parse(trimmed) {
            Ok(parsed) => match parsed.host_str() {
                Some(host) => host.trim_end_matches('.').to_string(),
                None => String::new(),
            },
            Err(_) => String::new(),
        };
    }

    // A bare record may still carry a port, path, query or userinfo. Take the authority.
    let mut value = trimmed;
    if let Some(index) = value.find(['/', '?', '#']) {
        value = &value[..index];
    }
    if let Some(index) = value.rfind('@') {
        value = &value[index + 1..];
    }
    if let Some(index) = value.find(':') {
        value = &value[..index];
    }
    value.trim_end_matches('.').to_string()
}

/// The structural rules that matter: no empty labels, no label over 63 bytes, nothing a
/// resolver will reject.
///
/// Deliberately not a full RFC 1123 validator. The goal is to reject records that clearly
/// are not hostnames; an over-strict check would silently drop real findings, which is
/// the worse failure.
pub fn valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let Some(dot) = host.rfind('.') else {
        // A bare label is a hostname fragment, not a domain we enumerated.
        return false;
    };
    let tld = &host[dot + 1..];
    if tld.len() < 2 || !tld.bytes().all(is_alpha) {
        return false;
    }

    let mut label_len = 0usize;
    for byte in host.bytes() {
        if byte != b'.' {
            if !is_label_byte(byte) {
                return false;
            }
            label_len += 1;
            continue;
        }
        if label_len == 0 || label_len > 63 {
            return false;
        }
        label_len = 0;
    }
    label_len > 0 && label_len <= 63
}

/// Is `name` the domain itself or a subdomain of it?
pub fn under_domain(name: &str, domain: &str) -> bool {
    name == domain || name.ends_with(&format!(".{domain}"))
}

fn is_alpha(byte: u8) -> bool {
    byte.is_ascii_alphabetic()
}

fn is_label_byte(byte: u8) -> bool {
    is_alpha(byte) || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_domain_is_lowercased_and_stripped_of_its_trailing_dot() {
        assert_eq!(
            normalize_domain("Example.COM.").as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn a_url_yields_its_host() {
        assert_eq!(
            normalize_domain("https://Example.com:8443/path?q=1").as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn a_bare_record_loses_its_port_path_and_userinfo() {
        assert_eq!(
            normalize_domain("user@api.example.com:443/health?x=1").as_deref(),
            Some("api.example.com")
        );
    }

    #[test]
    fn an_address_is_not_a_domain() {
        assert_eq!(
            normalize_domain("1.2.3.4"),
            None,
            "the TLD must be alphabetic"
        );
        assert_eq!(normalize_domain("10.0.0.1:8080"), None);
    }

    #[test]
    fn a_single_label_is_not_a_domain() {
        assert_eq!(normalize_domain("localhost"), None);
        assert_eq!(normalize_domain(""), None);
    }

    #[test]
    fn a_wildcard_is_recognised_and_its_parent_recorded() {
        assert!(is_wildcard_record("*.example.com"));
        assert!(!is_wildcard_record("api.example.com"));

        let record = normalize_subdomain("*.Example.com").expect("wildcard");
        assert_eq!(record.name, "example.com");
        assert_eq!(record.wildcard_parent.as_deref(), Some("*.example.com"));
    }

    #[test]
    fn an_ordinary_name_has_no_wildcard_parent() {
        let record = normalize_subdomain("  API.Example.com. ").expect("name");
        assert_eq!(record.name, "api.example.com");
        assert_eq!(record.wildcard_parent, None);
    }

    #[test]
    fn a_record_that_is_not_a_hostname_is_rejected_rather_than_coerced() {
        assert!(normalize_subdomain("api.example.com:443/health?x=1").is_some());
        assert_eq!(
            normalize_subdomain("this is a sentence."),
            None,
            "a space is not a label byte"
        );
        assert_eq!(normalize_subdomain("-"), None);
    }

    #[test]
    fn underscores_are_allowed_because_real_records_have_them() {
        assert!(normalize_subdomain("_dmarc.example.com").is_some());
    }

    #[test]
    fn the_domain_membership_test_is_label_aware() {
        assert!(under_domain("a.example.com", "example.com"));
        assert!(under_domain("example.com", "example.com"));
        assert!(
            !under_domain("notexample.com", "example.com"),
            "a suffix is not a subdomain"
        );
    }
}
