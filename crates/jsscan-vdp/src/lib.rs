//! Disclosure-programme discovery: the record, and the scope derived from it.
//!
//! Ported from `internal/vdp`, first layer: the data model, host normalisation and the
//! machine-readable host scope. The network half — security.txt fetch, platform dump
//! downloads, the bounded own-site probe, `Lookup` — lands with the VDP route, where a
//! client with the crawl's caps exists.
//!
//! Everything discovered is evidence of the authorisation a scan ran under, so the record
//! is stored verbatim and this module never rewrites the published text: identifiers are
//! kept exactly as published, and normalisation exists only for comparison.

pub mod live;
pub mod scope;

use serde::{Deserialize, Serialize};

pub use scope::{
    derive_host_scope, has_operator_policy, is_operator_source, HostScope, OperatorSource,
    OPERATOR_SOURCE,
};

/// One scope entry inside a programme.
///
/// `eligible_for_bounty` is absent when the platform does not publish the flag — absent
/// is "unknown", not "no".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    pub identifier: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub r#type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eligible_for_bounty: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub instruction: String,
}

/// One programme that covers the domain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    /// hackerone | bugcrowd | intigriti | yeswehack | disclose.io
    pub platform: String,
    #[serde(default)]
    pub handle: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub offers_bounties: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub in_scope: Vec<Asset>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub out_of_scope: Vec<Asset>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assoc: Vec<Assoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched: Vec<Matched>,
}

impl Program {
    /// Whether any matched entry is an in-scope relation.
    pub fn in_scope_match(&self) -> bool {
        self.matched
            .iter()
            .any(|matched| matched.kind != "out-of-scope")
    }
}

/// A domain association that is not scope: the security.txt that registers a registry
/// entry, the host a policy page lives on, a domain-shaped programme name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assoc {
    pub kind: String,
    pub value: String,
}

/// One scope entry or association that relates to the queried domain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Matched {
    pub identifier: String,
    pub kind: String,
}

/// A parsed RFC 9116 file; `raw` is kept verbatim.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityTxt {
    #[serde(default)]
    pub source_url: String,
    #[serde(default)]
    pub raw: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contacts: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expires: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub canonical: String,
}

impl SecurityTxt {
    /// Whether the parse found at least one known field. A page served at the security.txt
    /// locations that yields nothing familiar is not a security.txt.
    pub fn usable(&self) -> bool {
        !self.policy.is_empty()
            || !self.contacts.is_empty()
            || !self.expires.is_empty()
            || !self.canonical.is_empty()
    }
}

/// The policy document named by security.txt, a registry entry or a programme page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPage {
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(default)]
    pub status: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raw: String,
    #[serde(default)]
    pub fetched_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// One probed location. A note explains an absence (a robots.txt skip) without pretending
/// it was a hit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathHit {
    pub url: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub status: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raw: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// One cached platform dump.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetStatus {
    pub platform: String,
    pub file: String,
    #[serde(default)]
    pub mod_time: String,
    #[serde(default)]
    pub bytes: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// Everything discovered for one domain at one point in time.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub domain: String,
    #[serde(default)]
    pub fetched_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_txt: Option<SecurityTxt>,
    /// Set only when every security.txt candidate failed at the transport level — the own
    /// layer is then unchecked, not absent.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub security_txt_error: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub programs: Vec<Program>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_pages: Vec<PolicyPage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probe: Vec<PathHit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub datasets: Vec<DatasetStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl Record {
    pub fn note(&mut self, text: &str) {
        if !text.is_empty() {
            self.notes.push(text.to_string());
        }
    }

    /// Summarise the discovery: `platform`, `own`, `none` or `unknown`.
    ///
    /// `unknown` is never reported as `none`: a layer that could not be read proves
    /// nothing, and saying "no policy exists" when the check did not run is the kind of
    /// claim this project refuses to make.
    pub fn verdict(&self) -> &'static str {
        if self.programs.iter().any(Program::in_scope_match) {
            return "platform";
        }
        if self.own_evidence() {
            return "own";
        }
        if self.security_txt_error.is_empty() && self.platform_layer_checked() {
            return "none";
        }
        "unknown"
    }

    fn own_evidence(&self) -> bool {
        if self.security_txt.as_ref().is_some_and(SecurityTxt::usable) {
            return true;
        }
        if self
            .policy_pages
            .iter()
            .any(|page| page.status == 200 && !page.raw.is_empty())
        {
            return true;
        }
        self.probe.iter().any(|hit| hit.status == 200)
    }

    fn platform_layer_checked(&self) -> bool {
        self.datasets.iter().any(|dataset| dataset.bytes > 0)
    }
}

/// Reduce a user-supplied domain (URL, host:port, mixed case) to the form the record keys
/// on. A leading `*.` is preserved; the stored identifier is never rewritten.
pub fn normalize_domain(text: &str) -> String {
    normalize_host(text)
}

pub fn normalize_host(text: &str) -> String {
    let mut host = text.trim().to_lowercase();
    if let Some(index) = host.find("://") {
        host = host[index + 3..].to_string();
    }
    if let Some(index) = host.find(['/', '?', '#']) {
        host.truncate(index);
    }
    if let Some((head, port)) = host.rsplit_once(':') {
        if all_digits(port) {
            host = head.to_string();
        }
    }
    host.trim_end_matches('.').to_string()
}

pub fn all_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

/// Every host-shaped token inside a published identifier.
///
/// The dumps carry entries like "arlo.com (subdomains impacting …)" or
/// "intercomassets.com / *.intercomcdn.com", where the host is a substring — each token
/// that looks like a host is a candidate. The stored identifier stays intact.
pub fn asset_host_tokens(identifier: &str) -> Vec<String> {
    let mut text = identifier.to_lowercase();
    if let Some(index) = text.find("://") {
        text = text[index + 3..].to_string();
    }
    if let Some(index) = text.find(['?', '#']) {
        text.truncate(index);
    }
    text.split(['/', ' ', '\t', ',', ';'])
        .filter_map(trim_host_token)
        .collect()
}

/// Normalise one candidate token, rejecting anything that is not host-shaped (prose, path
/// segments, a bare `*`).
fn trim_host_token(token: &str) -> Option<String> {
    let mut token =
        token.trim_matches(|c| matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\''));
    if let Some((head, port)) = token.rsplit_once(':') {
        if all_digits(port) {
            token = head;
        }
    }
    let token = token.trim_end_matches('.');
    if token.is_empty() || token == "*" {
        return None;
    }
    if let Some(rest) = token.strip_prefix("*.") {
        return rest.contains('.').then(|| token.to_string());
    }
    token.contains('.').then(|| token.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalising_strips_the_parts_that_are_not_the_host() {
        assert_eq!(
            normalize_host("HTTPS://Example.COM:8443/a/b?c#d"),
            "example.com"
        );
        assert_eq!(normalize_host("example.com."), "example.com");
        assert_eq!(normalize_host("  *.Example.com "), "*.example.com");
    }

    #[test]
    fn identifiers_are_tokenised_but_never_rewritten() {
        let identifier = "intercomassets.com / *.intercomcdn.com";
        assert_eq!(
            asset_host_tokens(identifier),
            vec!["intercomassets.com", "*.intercomcdn.com"]
        );
        assert_eq!(identifier, "intercomassets.com / *.intercomcdn.com");
        assert!(asset_host_tokens("a bare label").is_empty());
        assert!(asset_host_tokens("*").is_empty());
    }

    #[test]
    fn the_verdict_never_reports_an_unchecked_layer_as_none() {
        let mut record = Record::default();
        assert_eq!(record.verdict(), "unknown", "nothing checked");

        record.datasets.push(DatasetStatus {
            platform: "hackerone".into(),
            bytes: 10,
            ..DatasetStatus::default()
        });
        assert_eq!(record.verdict(), "none", "checked, found nothing");

        record.security_txt_error = "timeout".into();
        assert_eq!(
            record.verdict(),
            "unknown",
            "a failed layer is not evidence"
        );

        record.security_txt = Some(SecurityTxt {
            policy: "https://example.com/policy".into(),
            ..SecurityTxt::default()
        });
        assert_eq!(record.verdict(), "own");

        record.programs.push(Program {
            platform: "hackerone".into(),
            matched: vec![Matched {
                identifier: "example.com".into(),
                kind: "exact".into(),
            }],
            ..Program::default()
        });
        assert_eq!(record.verdict(), "platform");
    }

    #[test]
    fn an_out_of_scope_only_match_is_not_platform_coverage() {
        let program = Program {
            matched: vec![Matched {
                identifier: "legacy.example.com".into(),
                kind: "out-of-scope".into(),
            }],
            ..Program::default()
        };
        assert!(!program.in_scope_match());
    }
}
