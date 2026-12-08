//! The resolution pass: which names exist, and which sources told the truth.
//!
//! The measurement is the point. `resolved` counts *hosts*; the per-source tallies count
//! *claims*. A source whose names all resolve is a source to trust, and one whose names
//! do not is a source to check — that is how a fabricated passive-DNS answer is caught
//! without a second provider to compare against.
//!
//! Nothing is dropped. A name that does not resolve is not a fabrication on its own, and
//! the live stage still probes it: "this name is dead" is evidence too.
//!
//! Ported from `internal/enum/resolve.go`.
//!
//! **Divergence:** Go runs eight lookups at a time behind a semaphore. This is
//! sequential, so the counts are identical and a 5,000-name run is slower. Concurrency
//! here is a throughput decision and belongs with the resolver that owns the socket
//! limits, not in the report.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

/// A candidate name and the sources that reported it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Name {
    pub name: String,
    pub sources: Vec<String>,
}

/// One lookup's outcome. **`Unknown` is not absence** — a timeout proves nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Found(Vec<IpAddr>),
    Absent,
    Unknown,
}

/// What a resolver must provide. `Sync` because the resolve and fabrication
/// passes run lookups concurrently on shared references.
pub trait Resolver: Sync {
    fn lookup_host(&self, name: &str) -> Lookup;
}

/// Bounds on the pass.
#[derive(Debug, Clone)]
pub struct ResolveOptions {
    pub max_lookups: usize,
    /// Kept for the resolver's own timeout; this module does not enforce it.
    pub lookup_timeout: Duration,
    /// Lookups in flight at once (Go resolves 8-concurrent).
    pub concurrency: usize,
}

impl Default for ResolveOptions {
    fn default() -> Self {
        Self {
            max_lookups: 5000,
            lookup_timeout: Duration::from_secs(3),
            concurrency: DEFAULT_CONCURRENCY,
        }
    }
}

/// Lookups in flight at once for the resolve and fabrication passes.
pub const DEFAULT_CONCURRENCY: usize = 8;

/// What the pass found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolveReport {
    pub names: usize,
    pub resolved: usize,
    pub unresolved: usize,
    pub unverified: usize,
    pub looked_up: usize,
    pub source_resolves: BTreeMap<String, usize>,
    pub source_totals: BTreeMap<String, usize>,
}

/// Resolve every name within the budget, and attribute the results to the sources.
pub fn resolve_names(
    names: &[Name],
    resolver: &dyn Resolver,
    options: &ResolveOptions,
) -> ResolveReport {
    let mut report = ResolveReport {
        names: names.len(),
        ..Default::default()
    };
    if names.is_empty() {
        return report;
    }

    let limit = if options.max_lookups == 0 {
        5000
    } else {
        options.max_lookups
    }
    .min(names.len());
    report.looked_up = limit;

    // One flag per looked-up name: whether it resolved. Attribution below needs the
    // per-name answer, not just the totals. Lookups run concurrently in fixed
    // chunks (Go: 8): DNS latency dominates this pass, and a 5k-name estate spent
    // a minute serially in timeouts alone. Chunking keeps result order identical
    // to the serial pass, so every count and attribution is unchanged.
    let concurrency = options.concurrency.max(1);
    let mut resolved: Vec<bool> = Vec::with_capacity(limit);
    let mut counts = [0usize; 3]; // resolved, unresolved, unverified

    for batch in names.iter().take(limit).collect::<Vec<_>>().chunks(concurrency) {
        let mut lookups: Vec<Lookup> = Vec::with_capacity(batch.len());
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(batch.len());
            for name in batch {
                handles.push(scope.spawn(move || resolver.lookup_host(&name.name)));
            }
            for handle in handles {
                lookups.push(handle.join().unwrap_or(Lookup::Unknown));
            }
        });
        for lookup in lookups {
            let found = match lookup {
                // An empty answer is not a host, whatever the resolver claims.
                Lookup::Found(addresses) if !addresses.is_empty() => {
                    counts[0] += 1;
                    true
                }
                Lookup::Found(_) | Lookup::Absent => {
                    counts[1] += 1;
                    false
                }
                Lookup::Unknown => {
                    counts[2] += 1;
                    false
                }
            };
            resolved.push(found);
        }
    }
    report.resolved = counts[0];
    report.unresolved = counts[1];
    report.unverified += counts[2];

    // Names past the budget were never asked about: unverified, not absent.
    report.unverified += names.len() - limit;

    for (index, name) in names.iter().enumerate() {
        for source in &name.sources {
            *report.source_totals.entry(source.clone()).or_insert(0) += 1;
            if resolved.get(index).copied().unwrap_or(false) {
                *report.source_resolves.entry(source.clone()).or_insert(0) += 1;
            }
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        answers: Vec<Lookup>,
    }

    impl Fake {
        fn new(answers: Vec<Lookup>) -> Self {
            Self { answers }
        }
    }

    impl Resolver for Fake {
        fn lookup_host(&self, name: &str) -> Lookup {
            let index = name.split('.').next().unwrap_or("");
            let index: usize = index.trim_start_matches('h').parse().unwrap_or(0);
            self.answers.get(index).cloned().unwrap_or(Lookup::Unknown)
        }
    }

    fn address(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    fn names(count: usize) -> Vec<Name> {
        (0..count)
            .map(|index| Name {
                name: format!("h{index}.example.com"),
                sources: vec!["crtsh".to_string()],
            })
            .collect()
    }

    #[test]
    fn an_empty_input_is_an_empty_report() {
        let report = resolve_names(&[], &Fake::new(vec![]), &ResolveOptions::default());
        assert_eq!(report.names, 0);
        assert_eq!(report.looked_up, 0);
    }

    #[test]
    fn resolved_absent_and_unknown_are_counted_apart() {
        let resolver = Fake::new(vec![
            Lookup::Found(vec![address("93.184.216.34")]),
            Lookup::Absent,
            Lookup::Unknown,
        ]);
        let report = resolve_names(&names(3), &resolver, &ResolveOptions::default());

        assert_eq!(report.resolved, 1);
        assert_eq!(report.unresolved, 1);
        assert_eq!(report.unverified, 1, "a timeout is not proof of absence");
    }

    #[test]
    fn an_empty_answer_is_not_a_host() {
        let resolver = Fake::new(vec![Lookup::Found(vec![])]);
        let report = resolve_names(&names(1), &resolver, &ResolveOptions::default());
        assert_eq!(report.resolved, 0);
        assert_eq!(report.unresolved, 1);
    }

    #[test]
    fn past_the_budget_names_are_unverified_not_absent() {
        let resolver = Fake::new(vec![Lookup::Found(vec![address("93.184.216.34")]); 10]);
        let options = ResolveOptions {
            max_lookups: 2,
            ..Default::default()
        };
        let report = resolve_names(&names(5), &resolver, &options);

        assert_eq!(report.looked_up, 2);
        assert_eq!(report.resolved, 2);
        assert_eq!(
            report.unverified, 3,
            "the budget ran out, it did not prove anything"
        );
        assert_eq!(report.unresolved, 0);
    }

    #[test]
    fn sources_are_credited_only_when_their_names_resolve() {
        let mut candidates = names(2);
        candidates[0].sources = vec!["crtsh".to_string()];
        candidates[1].sources = vec!["fabricated".to_string()];

        let resolver = Fake::new(vec![
            Lookup::Found(vec![address("93.184.216.34")]),
            Lookup::Absent,
        ]);
        let report = resolve_names(&candidates, &resolver, &ResolveOptions::default());

        assert_eq!(report.source_totals.get("crtsh"), Some(&1));
        assert_eq!(report.source_resolves.get("crtsh"), Some(&1));
        assert_eq!(report.source_totals.get("fabricated"), Some(&1));
        assert_eq!(
            report.source_resolves.get("fabricated"),
            None,
            "a source with no resolutions earns no credit"
        );
    }
}
