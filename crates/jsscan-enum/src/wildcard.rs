//! Wildcard detection: does this domain answer for names that do not exist?
//!
//! A catch-all DNS record answers for every label, so a source handing back a thousand
//! subdomains proves nothing — they may all be the same landing page. The guard is to
//! ask for names that cannot exist: three random labels, resolved before anything else
//! is believed.
//!
//! Two properties of the probe label are load-bearing, and the Go source says why: it
//! must never have been asked before by anyone, and it must not be predictable. A label
//! an attacker could pre-create, or guess, could be made to return NXDOMAIN against a
//! domain that genuinely has a catch-all — disabling the one guard the rest of the
//! enumeration depends on.
//!
//! **Therefore the label source is injected, not hard-coded.** This module cannot
//! generate an unpredictable label without a cryptographic RNG, and pretending
//! `DefaultHasher` is one would be the exact failure the Go comment warns about. The
//! caller supplies labels; the real source uses OS randomness, and tests supply fixed
//! ones.
//!
//! Ported from `internal/enum/wildcard.go`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// How many bytes of a wildcard response the fingerprint covers.
///
/// The profile capture and the live comparison must read the **same** bytes: a hash over
/// 64 KiB can never equal a hash over 4 KiB, so for any larger page the clone filter
/// silently stops matching and every catch-all host is reported alive. The Go comment
/// records a real scan where 88 of 104 "alive" hosts were one landing page.
pub const WILDCARD_BODY_CAP: usize = 4096;

/// Probes per domain.
pub const PROBES: usize = 3;

/// The fingerprint of a catch-all response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WildcardProfile {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub http_status_code: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub response_hash: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub content_length: usize,
}

fn is_zero(value: &u16) -> bool {
    *value == 0
}

fn is_zero_u64(value: &usize) -> bool {
    *value == 0
}

/// What a lookup returns. `Unknown` is a resolver failure, not an absence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Found(Vec<String>),
    Absent,
    Unknown(String),
}

/// Where probe labels come from.
pub trait Labels {
    /// The next label — 20 random characters in the real implementation.
    fn next_label(&self) -> String;
}

/// A response fingerprint, as the caller measured it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    pub status: u16,
    pub body_hash: String,
    pub content_length: usize,
}

/// How the fingerprint is captured. Injected so this module needs no HTTP client.
pub trait Fingerprinter {
    /// Fetch `url` and return its fingerprint, or `None` if the request failed.
    fn capture(&self, url: &str) -> Option<Fingerprint>;
}

/// Resolve three random labels under `domain` and fingerprint the first one that answers.
///
/// Returns `Ok(None)` when the domain is not a wildcard, `Err` when every probe failed
/// for a reason other than NXDOMAIN (a blackholing resolver must be visible, not silent).
pub fn probe_profile(
    domain: &str,
    labels: &dyn Labels,
    lookup: &dyn Fn(&str) -> Answer,
    fingerprinter: &dyn Fingerprinter,
) -> Result<Option<WildcardProfile>, String> {
    let mut probes = Vec::with_capacity(PROBES);
    for _ in 0..PROBES {
        probes.push(format!("{}.{domain}", labels.next_label()));
    }

    let mut addresses: Vec<String> = Vec::new();
    let mut last_error: Option<String> = None;

    for probe in &probes {
        match lookup(probe) {
            Answer::Found(found) if !found.is_empty() => addresses.extend(found),
            Answer::Found(_) | Answer::Absent => {}
            Answer::Unknown(message) => last_error = Some(message),
        }
    }

    if addresses.is_empty() {
        return match last_error {
            Some(message) => Err(message),
            None => Ok(None),
        };
    }

    // Sorted rather than insertion-ordered: the Go version iterates a map, which is
    // deliberately unordered, and a fingerprint that varies between runs would make the
    // stored profile useless.
    let unique: BTreeSet<String> = addresses.into_iter().collect();

    let mut profile = WildcardProfile {
        ips: unique.into_iter().collect(),
        ..Default::default()
    };

    // The first probe answers for all of them; fingerprinting it is what makes the
    // catch-all recognisable later.
    for scheme in ["https", "http"] {
        let url = format!("{scheme}://{}/", probes[0]);
        if let Some(fingerprint) = fingerprinter.capture(&url) {
            profile.http_status_code = fingerprint.status;
            profile.response_hash = fingerprint.body_hash;
            profile.content_length = fingerprint.content_length;
            break;
        }
    }

    Ok(Some(profile))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedLabels;

    impl Labels for FixedLabels {
        fn next_label(&self) -> String {
            "jsscan-probe-aaaaaaaaaaaaaaaaaaaa".to_string()
        }
    }

    struct NoFingerprint;

    impl Fingerprinter for NoFingerprint {
        fn capture(&self, _url: &str) -> Option<Fingerprint> {
            None
        }
    }

    struct OneFingerprint;

    impl Fingerprinter for OneFingerprint {
        fn capture(&self, url: &str) -> Option<Fingerprint> {
            // Only https answers, so the http fallback must not be used.
            if !url.starts_with("https://") {
                return None;
            }
            Some(Fingerprint {
                status: 200,
                body_hash: "hash".to_string(),
                content_length: 4096,
            })
        }
    }

    #[test]
    fn a_domain_that_answers_everything_is_a_wildcard() {
        let profile = probe_profile(
            "example.com",
            &FixedLabels,
            &|_name| {
                Answer::Found(vec![
                    "93.184.216.34".to_string(),
                    "93.184.216.34".to_string(),
                ])
            },
            &NoFingerprint,
        )
        .expect("probe")
        .expect("wildcard");

        assert_eq!(
            profile.ips,
            vec!["93.184.216.34".to_string()],
            "duplicates collapse"
        );
    }

    #[test]
    fn a_domain_with_no_catch_all_is_not_a_wildcard() {
        let profile = probe_profile(
            "example.com",
            &FixedLabels,
            &|_name| Answer::Absent,
            &NoFingerprint,
        )
        .expect("probe");
        assert_eq!(
            profile, None,
            "NXDOMAIN for random labels means no catch-all"
        );
    }

    #[test]
    fn a_blackholing_resolver_is_an_error_not_a_verdict() {
        let result = probe_profile(
            "example.com",
            &FixedLabels,
            &|_name| Answer::Unknown("timeout".to_string()),
            &NoFingerprint,
        );
        assert!(
            result.is_err(),
            "an unanswered probe must not read as 'no wildcard'"
        );
    }

    #[test]
    fn the_fingerprint_uses_the_first_scheme_that_answers() {
        let profile = probe_profile(
            "example.com",
            &FixedLabels,
            &|_name| Answer::Found(vec!["93.184.216.34".to_string()]),
            &OneFingerprint,
        )
        .expect("probe")
        .expect("wildcard");

        assert_eq!(profile.http_status_code, 200);
        assert_eq!(profile.response_hash, "hash");
        assert_eq!(profile.content_length, 4096);
    }

    #[test]
    fn the_body_cap_is_four_kibibytes() {
        assert_eq!(WILDCARD_BODY_CAP, 4096);
    }
}
