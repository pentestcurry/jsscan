//! Liveness classification: what a probe result is called, and what a dangling
//! CNAME means.
//!
//! Ported from `internal/live`. The decision layer lives here in `lib.rs`: the host
//! and result shapes, host normalisation, the wildcard-clone rules, failure
//! classification, and the takeover fingerprint set with its reload. The probe
//! pipeline lives in [`check`]: the same orchestration Go's `Check` runs, over
//! injected transports, with the runner supplying the production implementations.

pub mod check;
mod defaults;
pub mod tech_hints;

use std::collections::{BTreeMap, HashSet};
use std::sync::{OnceLock, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use check::{check, NameResolver, Options, ProbeHit, Probes};
pub use tech_hints::extract_tech_hints;

pub const STATUS_ALIVE: &str = "alive";
pub const STATUS_ALIVE_RESTRICTED: &str = "alive_restricted";
pub const STATUS_WILDCARD_CLONE: &str = "wildcard_clone";
/// The name has a CNAME whose target no longer resolves: the record outlived the resource.
pub const STATUS_DANGLING: &str = "dangling";
/// No address record, but other record types exist. The name is a live DNS entity even
/// though nothing connects to it.
pub const STATUS_DNS_ONLY: &str = "dns_only";
pub const STATUS_DEAD: &str = "dead";
pub const STATUS_NO_HTTP: &str = "no_http";
pub const STATUS_NOT_CHECKED: &str = "not_checked";

/// One host's liveness row, with Go's JSON shape.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Host {
    pub host: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub code: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_valid: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default)]
    pub elapsed_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_info: Option<Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cname: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dns_records: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tech_hints: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ech_adserved: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub response_hash: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub content_length: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_ports: Vec<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub takeover_provider: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub takeover_claimable: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub takeover_vulnerable: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub warning: String,
}

/// The status histogram a result carries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub total: i64,
    pub alive: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub alive_restricted: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub wildcard_clone: i64,
    pub dangling: i64,
    pub dns_only: i64,
    pub dead: i64,
    pub no_http: i64,
    pub not_checked: i64,
}

/// One liveness run's outcome. Findings travel with the run, not with a host row:
/// the store persists hosts, and findings have their own table.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ScanResult {
    pub domain: String,
    pub hosts: Vec<Host>,
    pub counts: Counts,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<jsscan_signals::Finding>,
}

fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Reduce a host to lower case and strip the parts that are not the host.
///
/// A wildcard entry is refused: `*.example.com` is a pattern, never a liveness target, and
/// silently treating it as a host would put a name nobody asked about into the liveness
/// table. Bracketed IPv6 is refused for the same reason — it is not a useful target for
/// this stage.
pub fn normalize_host(raw: &str) -> String {
    let mut host = ascii_lower(raw.trim());
    if host.is_empty() {
        return String::new();
    }
    if host.starts_with("*.") {
        return String::new();
    }
    if let Some(index) = host.find("://") {
        host = host[index + 3..].to_string();
    }
    if let Some(index) = host.find(['/', '?', '#']) {
        host.truncate(index);
    }
    if let Some(index) = host.rfind('@') {
        host = host[index + 1..].to_string();
    }
    if host.starts_with('[') {
        return String::new();
    }
    if let Some(index) = host.find(':') {
        host.truncate(index);
    }
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.contains(' ') {
        return String::new();
    }
    host.to_string()
}

/// ASCII-only lower casing: hostnames are ASCII and the common path is already lowercase,
/// so this avoids a copy when nothing changes.
pub fn ascii_lower(text: &str) -> String {
    let bytes = text.as_bytes();
    match bytes.iter().position(|byte| byte.is_ascii_uppercase()) {
        None => text.to_string(),
        Some(_) => text
            .bytes()
            .map(|byte| byte.to_ascii_lowercase() as char)
            .collect(),
    }
}

/// The catch-all profile a wildcard DNS/HTTP probe built: the addresses it resolved to, and
/// the response it returns.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WildcardMatcher {
    pub ips: HashSet<String>,
    pub status_code: i64,
    pub response_hash: String,
    pub content_length: i64,
}

/// Whether every resolved address is inside the wildcard's address set.
pub fn is_wildcard_dns_match(ips: &[String], matcher: Option<&WildcardMatcher>) -> bool {
    let Some(matcher) = matcher else {
        return false;
    };
    if matcher.ips.is_empty() {
        return false;
    }
    ips.iter().all(|ip| matcher.ips.contains(ip))
}

/// Whether a response matches the wildcard profile: the same status code, and either the
/// same response hash or a content length within two percent.
///
/// The hash is over the same byte window on both sides; a probe that read a different
/// number of bytes would stop matching and every catch-all host would come back alive.
pub fn is_wildcard_http_match(
    code: i64,
    response_hash: &str,
    content_length: i64,
    matcher: Option<&WildcardMatcher>,
) -> bool {
    let Some(matcher) = matcher else {
        return false;
    };
    if code != matcher.status_code {
        return false;
    }
    if !matcher.response_hash.is_empty() && response_hash == matcher.response_hash {
        return true;
    }
    if matcher.content_length > 0 && content_length > 0 {
        let difference = (content_length - matcher.content_length).abs() as f64;
        let threshold = matcher.content_length as f64 * 0.02;
        if difference <= threshold {
            return true;
        }
    }
    false
}

/// A transport failure, as the probe adapter reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeFailure {
    Refused,
    Timeout,
    Reset,
    Unreachable,
    Tls(String),
    Other(String),
}

impl ProbeFailure {
    /// Name the failure so "nothing is listening there" can be told apart from "these
    /// packets are being dropped". Refused means try another port; timeout usually means a
    /// firewall and is not worth chasing.
    pub fn class(&self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Timeout => "timeout",
            Self::Reset => "reset",
            Self::Unreachable => "unreachable",
            Self::Tls(_) => "tls-error",
            Self::Other(_) => "error",
        }
    }
}

/// Render one probe attempt for the operator-facing reason string.
pub fn scheme_fail(ok: bool, failure: Option<&ProbeFailure>) -> &'static str {
    if ok {
        return "ok";
    }
    match failure {
        None => "error",
        Some(failure) => failure.class(),
    }
}

/// Whether a failure is worth one retry with a different User-Agent. WAFs commonly drop
/// unknown agents, which is indistinguishable from a dead host on the first attempt.
pub fn is_retryable_probe(class: &str) -> bool {
    matches!(class, "timeout" | "reset" | "error")
}

/// A resolver failure, in the terms the reason string uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsFailure {
    NotFound,
    Timeout,
    Temporary,
    Cancelled,
    Other(String),
}

/// The operator-facing DNS reason.
pub fn dns_reason(failure: &DnsFailure) -> &'static str {
    match failure {
        DnsFailure::NotFound => "nxdomain",
        DnsFailure::Timeout => "dns timeout",
        DnsFailure::Temporary => "dns temporary failure",
        DnsFailure::Cancelled => "cancelled",
        DnsFailure::Other(_) => "dns error",
    }
}

// ── takeover fingerprints ──────────────────────────────────────────────────────

/// One provider's dangling-hostname signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TakeoverSignature {
    pub provider: String,
    pub cname_suffixes: Vec<String>,
    pub body_fingerprints: Vec<String>,
    pub status_codes: Vec<i64>,
    /// Whether a third party can register the provider's hostname.
    ///
    /// Edge CDN hostnames cannot be re-registered, so a dangling record there is a
    /// misconfiguration rather than an exploitable takeover. Derived from the non-claimable
    /// list and never read from a fingerprint file: that list is authoritative.
    #[serde(skip)]
    pub claimable: bool,
}

impl TakeoverSignature {
    pub fn new(
        provider: &str,
        cname_suffixes: &[&str],
        body_fingerprints: &[&str],
        status_codes: &[i64],
    ) -> Self {
        Self {
            provider: provider.to_string(),
            cname_suffixes: cname_suffixes.iter().map(|s| s.to_string()).collect(),
            body_fingerprints: body_fingerprints.iter().map(|s| s.to_string()).collect(),
            status_codes: status_codes.to_vec(),
            claimable: true,
        }
    }
}

/// Provider hostnames a third party cannot register even when the record is dangling.
const NON_CLAIMABLE_PROVIDERS: [&str; 1] = ["AWS CloudFront"];

fn apply_claimable(signatures: &mut [TakeoverSignature]) {
    for signature in signatures {
        signature.claimable = !NON_CLAIMABLE_PROVIDERS.contains(&signature.provider.as_str());
    }
}

struct TakeoverState {
    signatures: Vec<TakeoverSignature>,
    revision: String,
}

fn takeover_state() -> &'static RwLock<TakeoverState> {
    static STATE: OnceLock<RwLock<TakeoverState>> = OnceLock::new();
    STATE.get_or_init(|| {
        let mut signatures = defaults::default_takeover_signatures();
        apply_claimable(&mut signatures);
        RwLock::new(TakeoverState {
            signatures,
            revision: "embedded-2026-10-23".to_string(),
        })
    })
}

/// Replace the active signature set and return its revision.
///
/// An empty revision is derived from the file's sha256. A malformed document leaves the
/// previous set in place — a failed reload must never disarm the check.
pub fn load_takeover_fingerprints(data: &[u8]) -> Result<String, String> {
    #[derive(Deserialize)]
    struct Document {
        #[serde(default)]
        revision: String,
        #[serde(default)]
        signatures: Vec<SignatureWire>,
    }
    #[derive(Deserialize)]
    struct SignatureWire {
        #[serde(default)]
        provider: String,
        #[serde(default)]
        cname_suffixes: Vec<String>,
        #[serde(default)]
        body_fingerprints: Vec<String>,
        #[serde(default)]
        status_codes: Vec<i64>,
    }

    let document: Document = serde_json::from_slice(data).map_err(|error| error.to_string())?;
    if document.signatures.is_empty() {
        return Err("fingerprint file has no signatures".to_string());
    }
    for signature in &document.signatures {
        if signature.provider.trim().is_empty() || signature.cname_suffixes.is_empty() {
            return Err(format!(
                "invalid takeover signature {:?}",
                signature.provider
            ));
        }
    }

    let mut signatures: Vec<TakeoverSignature> = document
        .signatures
        .into_iter()
        .map(|signature| TakeoverSignature {
            provider: signature.provider,
            cname_suffixes: signature.cname_suffixes,
            body_fingerprints: signature.body_fingerprints,
            status_codes: signature.status_codes,
            claimable: true,
        })
        .collect();
    apply_claimable(&mut signatures);

    let mut revision = document.revision.trim().to_string();
    if revision.is_empty() {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(data);
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        revision = format!("sha256:{}", &hex[..12]);
    }

    let mut state = takeover_state()
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    state.signatures = signatures;
    state.revision = revision.clone();
    Ok(revision)
}

/// The active signature set and its revision.
pub fn takeover_fingerprints() -> (Vec<TakeoverSignature>, String) {
    let state = takeover_state()
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    (state.signatures.clone(), state.revision.clone())
}

/// What the CNAME target does, as the caller's resolver found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetState {
    Resolves,
    Nxdomain,
    /// A transient failure or an unconfirmed quorum: not enough evidence either way.
    Unknown,
}

/// Classify a CNAME pointing at a provider hostname.
///
/// Returns the provider, whether its hostname can be re-registered, and whether the record
/// is a genuine takeover candidate. The strongest signal is a confirmed NXDOMAIN on the
/// target; while it still resolves, only the provider's unclaimed-resource fingerprint
/// counts, and a bare status code is never sufficient when fingerprints are defined for
/// that provider. A provider nobody can register — CloudFront — stays informational.
pub fn check_takeover(
    cname: &str,
    body: &str,
    status_code: i64,
    target: impl Fn(&str) -> TargetState,
) -> (String, bool, bool) {
    if cname.is_empty() {
        return (String::new(), false, false);
    }
    let cname = cname.trim_end_matches('.').to_lowercase();
    let body = body.to_lowercase();

    let signatures = {
        let state = takeover_state()
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.signatures.clone()
    };

    for signature in &signatures {
        let matched = signature
            .cname_suffixes
            .iter()
            .any(|suffix| cname.ends_with(&suffix.to_lowercase()));
        if !matched {
            continue;
        }

        match target(&cname) {
            TargetState::Nxdomain => {
                return (
                    signature.provider.clone(),
                    signature.claimable,
                    signature.claimable,
                )
            }
            TargetState::Unknown => continue,
            TargetState::Resolves => {}
        }

        let mut fingerprint_matched = signature
            .body_fingerprints
            .iter()
            .any(|fingerprint| body.contains(&fingerprint.to_lowercase()));
        if !fingerprint_matched && signature.body_fingerprints.is_empty() {
            fingerprint_matched = signature.status_codes.contains(&status_code);
        }
        if fingerprint_matched {
            return (
                signature.provider.clone(),
                signature.claimable,
                signature.claimable,
            );
        }
    }

    (String::new(), false, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalising_refuses_patterns_and_ipv6_but_strips_the_rest() {
        assert_eq!(normalize_host(" Example.COM. "), "example.com");
        assert_eq!(normalize_host("https://a.example/path?q#f"), "a.example");
        assert_eq!(normalize_host("a.example:8443"), "a.example");
        assert_eq!(normalize_host("user@a.example"), "a.example");
        assert_eq!(
            normalize_host("*.example.com"),
            "",
            "a pattern is not a target"
        );
        assert_eq!(normalize_host("[::1]"), "");
        assert_eq!(normalize_host("a b.example"), "");
    }

    #[test]
    fn ascii_lower_only_changes_uppercase() {
        assert_eq!(ascii_lower("Example.COM"), "example.com");
        assert_eq!(ascii_lower("example.com"), "example.com");
        assert_eq!(ascii_lower("ünïcode"), "ünïcode", "non-ASCII is left alone");
    }

    #[test]
    fn the_wildcard_dns_rule_needs_every_address_inside_the_profile() {
        let matcher = WildcardMatcher {
            ips: ["203.0.113.5".to_string()].into_iter().collect(),
            ..WildcardMatcher::default()
        };
        assert!(is_wildcard_dns_match(
            &["203.0.113.5".to_string()],
            Some(&matcher)
        ));
        assert!(!is_wildcard_dns_match(
            &["203.0.113.5".to_string(), "198.51.100.7".to_string()],
            Some(&matcher)
        ));
        assert!(!is_wildcard_dns_match(&["203.0.113.5".to_string()], None));
    }

    #[test]
    fn the_wildcard_http_rule_matches_hash_or_a_two_percent_length() {
        let matcher = WildcardMatcher {
            status_code: 200,
            response_hash: "abc".into(),
            content_length: 10_000,
            ..WildcardMatcher::default()
        };
        assert!(is_wildcard_http_match(200, "abc", 50, Some(&matcher)));
        assert!(is_wildcard_http_match(200, "other", 10_150, Some(&matcher)));
        assert!(!is_wildcard_http_match(
            200,
            "other",
            10_400,
            Some(&matcher)
        ));
        assert!(!is_wildcard_http_match(403, "abc", 10_000, Some(&matcher)));
        assert!(!is_wildcard_http_match(200, "abc", 10_000, None));
    }

    #[test]
    fn failures_are_named_and_only_some_are_retryable() {
        assert_eq!(ProbeFailure::Refused.class(), "refused");
        assert_eq!(ProbeFailure::Timeout.class(), "timeout");
        assert_eq!(ProbeFailure::Tls("handshake".into()).class(), "tls-error");
        assert_eq!(scheme_fail(true, None), "ok");
        assert_eq!(scheme_fail(false, None), "error");
        assert!(is_retryable_probe("timeout"));
        assert!(is_retryable_probe("error"));
        assert!(!is_retryable_probe("refused"));
        assert!(!is_retryable_probe("tls-error"));
    }

    #[test]
    fn dns_reasons_separate_absence_from_an_outage() {
        assert_eq!(dns_reason(&DnsFailure::NotFound), "nxdomain");
        assert_eq!(dns_reason(&DnsFailure::Timeout), "dns timeout");
        assert_eq!(dns_reason(&DnsFailure::Temporary), "dns temporary failure");
        assert_eq!(dns_reason(&DnsFailure::Other("boom".into())), "dns error");
    }

    /// The fingerprint set is process-global; tests that read or replace it must not run
    /// beside each other.
    fn global_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[test]
    fn the_embedded_set_is_the_go_list() {
        let _guard = global_lock();
        let (signatures, revision) = takeover_fingerprints();
        assert_eq!(revision, "embedded-2026-10-23");
        assert_eq!(signatures.len(), 32, "the Go list has 32 providers");

        let github = signatures
            .iter()
            .find(|signature| signature.provider == "GitHub Pages")
            .expect("GitHub Pages");
        assert!(github.cname_suffixes.contains(&".github.io".to_string()));
        assert!(github.claimable);

        let cloudfront = signatures
            .iter()
            .find(|signature| signature.provider == "AWS CloudFront")
            .expect("CloudFront");
        assert!(
            !cloudfront.claimable,
            "an AWS hostname cannot be re-registered"
        );
        assert_eq!(cloudfront.status_codes, vec![404, 403]);
    }

    #[test]
    fn a_reload_replaces_the_set_and_a_bad_one_leaves_it_alone() {
        let _guard = global_lock();
        let revision = load_takeover_fingerprints(
            br#"{"revision":"test-1","signatures":[{"provider":"Test Provider","cname_suffixes":[".test.example"],"body_fingerprints":["not found"]}]}"#,
        )
        .expect("load");
        assert_eq!(revision, "test-1");

        let (signatures, current) = takeover_fingerprints();
        assert_eq!(current, "test-1");
        assert_eq!(signatures.len(), 1);
        assert!(signatures[0].claimable);

        assert!(load_takeover_fingerprints(br#"{"signatures":[]}"#).is_err());
        let (signatures, current) = takeover_fingerprints();
        assert_eq!(current, "test-1", "a failed load must not disarm the check");
        assert_eq!(signatures.len(), 1);

        // Restore the embedded set for the other tests in this process.
        let mut embedded = defaults::default_takeover_signatures();
        apply_claimable(&mut embedded);
        let mut state = takeover_state()
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.signatures = embedded;
        state.revision = "embedded-2026-10-23".into();
    }

    #[test]
    fn a_confirmed_nxdomain_is_a_takeover_but_a_live_provider_is_not() {
        let _guard = global_lock();
        let (provider, claimable, vulnerable) =
            check_takeover("d999.github.io", "", 0, |_| TargetState::Nxdomain);
        assert_eq!(provider, "GitHub Pages");
        assert!(claimable && vulnerable);

        // CloudFront assigns its hostnames: dangling is a misconfiguration.
        let (provider, claimable, vulnerable) =
            check_takeover("d999.cloudfront.net", "Forbidden", 403, |_| {
                TargetState::Nxdomain
            });
        assert_eq!(provider, "AWS CloudFront");
        assert!(!claimable && !vulnerable);

        // A resolving target with a generic error page is not a takeover either.
        let (provider, _, vulnerable) = check_takeover(
            "d999.cloudfront.net",
            "The request could not be satisfied",
            502,
            |_| TargetState::Resolves,
        );
        assert_eq!(provider, "AWS CloudFront");
        assert!(!vulnerable);

        // An unconfirmed target proves nothing.
        let (provider, _, vulnerable) =
            check_takeover("d999.github.io", "", 0, |_| TargetState::Unknown);
        assert!(provider.is_empty() && !vulnerable);
    }

    #[test]
    fn a_resolving_target_needs_the_provider_fingerprint() {
        let _guard = global_lock();
        let (provider, claimable, vulnerable) =
            check_takeover("assets.s3.amazonaws.com", "NoSuchBucket", 404, |_| {
                TargetState::Resolves
            });
        assert_eq!(provider, "AWS S3");
        assert!(claimable && vulnerable);

        let (provider, _, vulnerable) = check_takeover(
            "assets.s3.amazonaws.com",
            "welcome to a healthy site",
            200,
            |_| TargetState::Resolves,
        );
        assert!(provider.is_empty() && !vulnerable);
    }

    #[test]
    fn the_host_row_serialises_like_go() {
        let host = Host {
            host: "a.example".into(),
            status: STATUS_ALIVE.into(),
            ips: vec!["203.0.113.5".into()],
            code: 200,
            tls_valid: Some(true),
            elapsed_ms: 12,
            ..Host::default()
        };
        let value = serde_json::to_value(&host).expect("json");
        assert_eq!(value["host"], "a.example");
        assert_eq!(value["status"], "alive");
        assert_eq!(value["tls_valid"], true);
        assert!(value.get("cname").is_none(), "omitempty");
        assert!(value.get("warning").is_none());
        assert_eq!(value["elapsed_ms"], 12);
    }
}
