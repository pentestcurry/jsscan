//! Running the sources and merging what they return.
//!
//! The shape of the Go `Discover` that matters here, in order:
//!
//! 1. **A wildcarded domain disqualifies DNS-based sources** before anything runs. Such a
//!    source resolves every candidate it is handed, so on a catch-all it returns
//!    fabrications that look exactly like hosts. It is *skipped with a reason*, not
//!    silently dropped — the operator needs to know why the list is shorter.
//! 2. **One source's failure never hides another's names.** Errors are collected per
//!    source and the merge continues, which is the difference between "three APIs
//!    answered" and "the scan failed".
//! 3. **Every name is normalised here**, once, so the merge key is the same for every
//!    source. A record that is not a hostname is rejected, and the rejection is invisible
//!    by design: the mismatch was the source's, not the target's.
//!
//! The DNS parts of Go's version — the wildcard probe and the unresolvable filter — are
//! inputs here (`wildcarded`) rather than calls, because they belong to the resolver and
//! are already ported in `wildcard.rs` and `resolve.rs`.

use crate::normalize_subdomain;
use crate::resolve::Name;

/// A passive source.
pub trait Source {
    fn name(&self) -> &str;
    /// Does this source verify names against live DNS? Such a source is unusable on a
    /// catch-all domain.
    fn resolves_live_dns(&self) -> bool {
        false
    }
    fn collect(&self, domain: &str) -> Result<Vec<String>, String>;
}

/// A source that failed, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceError {
    pub source: String,
    pub error: String,
}

/// A source that did not run, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skip {
    pub source: String,
    pub reason: String,
}

/// What enumeration produced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovered {
    pub domain: String,
    pub wildcarded: bool,
    /// Every surviving name, attributed to the sources that reported it, sorted.
    pub names: Vec<Name>,
    pub source_errors: Vec<SourceError>,
    pub skipped: Vec<Skip>,
    /// Names a source returned that were not hostnames.
    pub rejected: usize,
}

/// Run every source and merge the names.
pub fn discover(
    domain: &str,
    sources: &[&dyn Source],
    wildcarded: bool,
) -> Result<Discovered, String> {
    let Some(domain) = crate::normalize_domain(domain) else {
        return Err(format!("enum: {domain:?} is not a valid domain"));
    };

    let mut out = Discovered {
        domain: domain.clone(),
        wildcarded,
        ..Default::default()
    };

    let mut attribution: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();

    for source in sources {
        if wildcarded && source.resolves_live_dns() {
            out.skipped.push(Skip {
                source: source.name().to_string(),
                reason: "domain has a catch-all DNS record; this source resolves names \
                         against live DNS and would return fabrications"
                    .to_string(),
            });
            continue;
        }

        match source.collect(&domain) {
            Err(error) => out.source_errors.push(SourceError {
                source: source.name().to_string(),
                error,
            }),
            Ok(raw) => {
                for candidate in raw {
                    match normalize_subdomain(&candidate) {
                        Some(record) => {
                            // A wildcard pattern contributes no candidate host; its
                            // parent is what matters, and the probe already decided that.
                            if record.wildcard_parent.is_some() && record.name == domain {
                                continue;
                            }
                            attribution
                                .entry(record.name)
                                .or_default()
                                .push(source.name().to_string());
                        }
                        None => out.rejected += 1,
                    }
                }
            }
        }
    }

    out.names = attribution
        .into_iter()
        .map(|(name, mut sources)| {
            sources.sort();
            sources.dedup();
            Name { name, sources }
        })
        .collect();

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        name: &'static str,
        dns: bool,
        result: Result<Vec<&'static str>, &'static str>,
    }

    impl Source for Fake {
        fn name(&self) -> &str {
            self.name
        }

        fn resolves_live_dns(&self) -> bool {
            self.dns
        }

        fn collect(&self, _domain: &str) -> Result<Vec<String>, String> {
            self.result
                .as_ref()
                .map(|names| names.iter().map(|name| name.to_string()).collect())
                .map_err(|error| error.to_string())
        }
    }

    #[test]
    fn one_failing_source_does_not_hide_the_others() {
        let failing = Fake {
            name: "dead",
            dns: false,
            result: Err("429"),
        };
        let working = Fake {
            name: "live",
            dns: false,
            result: Ok(vec!["API.Example.com"]),
        };

        let result = discover("example.com", &[&failing, &working], false).expect("discover");

        assert_eq!(result.names.len(), 1);
        assert_eq!(
            result.names[0].name, "api.example.com",
            "normalised once, here"
        );
        assert_eq!(result.names[0].sources, vec!["live"]);
        assert_eq!(result.source_errors.len(), 1);
        assert_eq!(result.source_errors[0].source, "dead");
    }

    #[test]
    fn junk_is_rejected_and_counted() {
        let source = Fake {
            name: "noisy",
            dns: false,
            result: Ok(vec!["not a host", "api.example.com"]),
        };
        let result = discover("example.com", &[&source], false).expect("discover");

        assert_eq!(result.names.len(), 1);
        assert_eq!(
            result.rejected, 1,
            "the mismatch was the source's, not the target's"
        );
    }

    #[test]
    fn a_wildcard_domain_skips_dns_based_sources_with_a_reason() {
        let dns_source = Fake {
            name: "live-dns",
            dns: true,
            result: Ok(vec!["fabricated.example.com"]),
        };
        let result = discover("example.com", &[&dns_source], true).expect("discover");

        assert!(
            result.names.is_empty(),
            "a catch-all source returns fabrications"
        );
        assert_eq!(result.skipped.len(), 1);
        assert!(result.skipped[0].reason.contains("catch-all"));
    }

    #[test]
    fn a_name_from_two_sources_lists_both() {
        let first = Fake {
            name: "a",
            dns: false,
            result: Ok(vec!["shared.example.com"]),
        };
        let second = Fake {
            name: "b",
            dns: false,
            result: Ok(vec!["shared.example.com"]),
        };
        let result = discover("example.com", &[&first, &second], false).expect("discover");
        assert_eq!(result.names[0].sources, vec!["a", "b"]);
    }

    #[test]
    fn a_wildcard_record_does_not_become_a_candidate() {
        let source = Fake {
            name: "wayback",
            dns: false,
            result: Ok(vec!["*.example.com"]),
        };
        let result = discover("example.com", &[&source], false).expect("discover");
        assert!(result.names.is_empty(), "a pattern is not a host");
    }

    #[test]
    fn an_invalid_domain_is_refused() {
        let source = Fake {
            name: "x",
            dns: false,
            result: Ok(vec![]),
        };
        assert!(discover("not a domain", &[&source], false).is_err());
    }
}
