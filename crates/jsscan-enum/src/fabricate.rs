//! Which enumeration candidates are provably absent.
//!
//! A source that generates names rather than reporting them can inflate a run without
//! bound: one certificate feed produced 38,040 names for a single domain, 10,283 of them
//! carrying an all-digit label, and none of them alive. The filter is deliberately not a
//! name-shape heuristic — dropping every numeric label also drops real hosts — so absence
//! is established by DNS and only by DNS.
//!
//! Ported from `internal/enum/fabrication.go`. The lookup budget and the "keep on
//! anything but authoritative NXDOMAIN" rule are the important parts.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::Serialize;

use crate::resolve::{Lookup, Name, Resolver};

/// Bounds on the pass.
#[derive(Debug, Clone)]
pub struct FilterOptions {
    /// How many candidates are resolved. Zero means no bound. Names past the
    /// budget are kept unverified rather than dropped.
    pub max_lookups: usize,
    /// Kept for the resolver's own timeout; this module does not enforce it.
    pub lookup_timeout: Duration,
}

impl Default for FilterOptions {
    fn default() -> Self {
        Self {
            max_lookups: 5000,
            lookup_timeout: Duration::from_secs(3),
        }
    }
}

/// One shape of dropped names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FamilyReport {
    /// The name with each run of all-digit labels replaced by `#`.
    pub template: String,
    pub size: usize,
    pub dropped: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
}

/// What the filter did. Nothing is dropped silently.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FilterReport {
    pub candidates: usize,
    pub dropped: usize,
    pub kept: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub unverified: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub families: Vec<FamilyReport>,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Whether any label of the name is entirely digits. A label of `"0"` counts.
pub fn has_numeric_label(name: &str) -> bool {
    name.split('.').any(is_digits)
}

/// Collapse each run of consecutive all-digit labels into one `#`, so a family is a
/// shape rather than a combination: `0.92.127.ops.software` and `0.ops.software` share
/// a template instead of becoming two families of one.
pub fn family_key(name: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut run = 0usize;
    for label in name.split('.') {
        if is_digits(label) {
            run += 1;
            continue;
        }
        if run > 0 {
            out.push("#");
            run = 0;
        }
        out.push(label);
    }
    if run > 0 {
        out.push("#");
    }
    out.join(".")
}

fn is_digits(label: &str) -> bool {
    !label.is_empty() && label.bytes().all(|byte| byte.is_ascii_digit())
}

/// Drop candidates whose lookup answered authoritatively absent, and return the
/// survivors with a report. A timeout, a temporary failure or an empty answer keeps
/// the name: absence has to be proved, not assumed.
pub fn filter_unresolvable(
    names: &[Name],
    resolver: &dyn Resolver,
    options: &FilterOptions,
) -> (Vec<Name>, FilterReport) {
    let mut report = FilterReport::default();

    let mut candidates: Vec<usize> = Vec::new();
    let mut family_size: BTreeMap<String, usize> = BTreeMap::new();
    for (index, name) in names.iter().enumerate() {
        if !has_numeric_label(&name.name) {
            continue;
        }
        candidates.push(index);
        *family_size.entry(family_key(&name.name)).or_default() += 1;
    }
    report.candidates = candidates.len();

    let mut dropped = vec![false; names.len()];
    // Lookups run 8-concurrent in fixed chunks (the same shape as the resolve
    // pass): DNS latency dominates, and the serial loop spent its budget
    // waiting. The budget cut is identical — the first `max_lookups`
    // candidates are checked, the rest count unverified.
    let checked: Vec<usize> = if options.max_lookups > 0 {
        candidates.iter().take(options.max_lookups).copied().collect()
    } else {
        candidates.clone()
    };
    report.unverified = candidates.len() - checked.len();
    for batch in checked.chunks(crate::resolve::DEFAULT_CONCURRENCY) {
        let mut answers: Vec<Lookup> = Vec::with_capacity(batch.len());
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(batch.len());
            for &index in batch {
                handles.push(scope.spawn(move || resolver.lookup_host(&names[index].name)));
            }
            for handle in handles {
                answers.push(handle.join().unwrap_or(Lookup::Unknown));
            }
        });
        for (&index, answer) in batch.iter().zip(answers.iter()) {
            if matches!(answer, Lookup::Absent) {
                dropped[index] = true;
                report.dropped += 1;
            }
        }
    }

    let kept: Vec<Name> = names
        .iter()
        .zip(dropped.iter())
        .filter(|(_, is_dropped)| !**is_dropped)
        .map(|(name, _)| name.clone())
        .collect();
    report.kept = kept.len();

    let mut families: BTreeMap<String, (usize, BTreeSet<String>)> = BTreeMap::new();
    for &index in &candidates {
        let entry = families.entry(family_key(&names[index].name)).or_default();
        if dropped[index] {
            entry.0 += 1;
        }
        for source in &names[index].sources {
            entry.1.insert(source.clone());
        }
    }
    let mut rows: Vec<FamilyReport> = families
        .into_iter()
        .filter(|(_, (count, _))| *count > 0)
        .map(|(template, (count, sources))| FamilyReport {
            size: family_size.get(&template).copied().unwrap_or(0),
            template,
            dropped: count,
            sources: sources.into_iter().collect(),
        })
        .collect();
    rows.sort_by(|left, right| {
        right
            .dropped
            .cmp(&left.dropped)
            .then_with(|| left.template.cmp(&right.template))
    });
    report.families = rows;

    (kept, report)
}

/// The names a flood family produced: exactly one source reported them inside a
/// family whose drop rate proves the source was generating names rather than
/// finding them. Nothing is removed — the flag is evidence the store acts on,
/// matching Go's `markLowConfidence`.
pub fn low_confidence_names(names: &[Name], report: &FilterReport) -> BTreeSet<String> {
    let rates: BTreeMap<String, f64> = report
        .families
        .iter()
        .filter(|family| family.size > 0)
        .map(|family| {
            (
                family.template.clone(),
                family.dropped as f64 / family.size as f64,
            )
        })
        .collect();
    names
        .iter()
        .filter(|name| name.sources.len() == 1)
        .filter(|name| {
            rates
                .get(&family_key(&name.name))
                .is_some_and(|rate| *rate > 0.9)
        })
        .map(|name| name.name.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    struct Fake {
        answers: Vec<Lookup>,
    }

    impl Resolver for Fake {
        fn lookup_host(&self, name: &str) -> Lookup {
            let index: usize = name
                .split('.')
                .next()
                .unwrap_or("0")
                .trim_start_matches('n')
                .parse()
                .unwrap_or(0);
            self.answers.get(index).cloned().unwrap_or(Lookup::Unknown)
        }
    }

    fn address(text: &str) -> IpAddr {
        text.parse().expect("ip")
    }

    fn numeric(index: usize) -> Name {
        Name {
            name: format!("{index}.ops.software.nokia.com"),
            sources: vec!["ct".to_string()],
        }
    }

    #[test]
    fn numeric_labels_are_recognised() {
        assert!(has_numeric_label("0.cloud1.xpress.nokia.com"));
        assert!(has_numeric_label("202.tracking.e360.salesforce.com"));
        assert!(!has_numeric_label("a1.example.com"));
        assert!(!has_numeric_label("example.com"));
    }

    #[test]
    fn digit_runs_collapse_to_one_family() {
        assert_eq!(
            family_key("0.92.127.ops.software.nokia.com"),
            "#.ops.software.nokia.com"
        );
        assert_eq!(
            family_key("0.ops.software.nokia.com"),
            "#.ops.software.nokia.com"
        );
        assert_eq!(family_key("1.2.3.com"), "#.com");
    }

    #[test]
    fn only_authoritative_absence_drops() {
        let names = vec![numeric(0), numeric(1), numeric(2), numeric(3)];
        let resolver = Fake {
            answers: vec![
                Lookup::Found(vec![address("192.0.2.1")]),
                Lookup::Absent,
                Lookup::Unknown,
                Lookup::Found(Vec::new()),
            ],
        };
        let (kept, report) = filter_unresolvable(&names, &resolver, &FilterOptions::default());
        assert_eq!(report.candidates, 4);
        assert_eq!(report.dropped, 1, "only the NXDOMAIN is dropped");
        assert_eq!(report.kept, 3);
        assert_eq!(kept.len(), 3);
        assert!(kept.iter().all(|name| name.name != names[1].name));
    }

    #[test]
    fn non_numeric_names_are_never_candidates() {
        let names = vec![Name {
            name: "api.example.com".to_string(),
            sources: Vec::new(),
        }];
        let resolver = Fake {
            answers: vec![Lookup::Absent],
        };
        let (kept, report) = filter_unresolvable(&names, &resolver, &FilterOptions::default());
        assert_eq!(report.candidates, 0);
        assert_eq!(report.dropped, 0);
        assert_eq!(
            kept.len(),
            1,
            "no lookup was spent, and nothing was dropped"
        );
    }

    #[test]
    fn the_budget_keeps_the_tail_unverified() {
        let names = vec![numeric(0), numeric(1), numeric(2)];
        let resolver = Fake {
            answers: vec![Lookup::Absent, Lookup::Absent, Lookup::Absent],
        };
        let options = FilterOptions {
            max_lookups: 1,
            ..FilterOptions::default()
        };
        let (kept, report) = filter_unresolvable(&names, &resolver, &options);
        assert_eq!(report.dropped, 1);
        assert_eq!(
            report.unverified, 2,
            "past the budget is unverified, not absent"
        );
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn the_family_report_names_the_shape_and_sources() {
        let names = vec![numeric(0), numeric(1), numeric(2)];
        let resolver = Fake {
            answers: vec![Lookup::Absent, Lookup::Absent, Lookup::Absent],
        };
        let (_, report) = filter_unresolvable(&names, &resolver, &FilterOptions::default());
        assert_eq!(report.families.len(), 1);
        assert_eq!(report.families[0].template, "#.ops.software.nokia.com");
        assert_eq!(report.families[0].size, 3);
        assert_eq!(report.families[0].dropped, 3);
        assert_eq!(report.families[0].sources, vec!["ct".to_string()]);
    }

    #[test]
    fn low_confidence_flags_single_source_flood_survivors() {
        let names = vec![
            Name {
                name: "9.9.ops.software.nokia.com".to_string(),
                sources: vec!["anubis".to_string()],
            },
            Name {
                name: "10.10.ops.software.nokia.com".to_string(),
                sources: vec!["anubis".to_string()],
            },
            Name {
                name: "real.ops.software.nokia.com".to_string(),
                sources: vec!["anubis".to_string(), "crtsh".to_string()],
            },
            Name {
                name: "api-v2.upstox.com".to_string(),
                sources: vec!["findomain".to_string()],
            },
        ];
        let report = FilterReport {
            families: vec![FamilyReport {
                template: "#.ops.software.nokia.com".to_string(),
                size: 20,
                dropped: 19,
                sources: vec!["anubis".to_string()],
            }],
            ..FilterReport::default()
        };
        let flagged = low_confidence_names(&names, &report);
        assert!(flagged.contains("9.9.ops.software.nokia.com"));
        assert!(flagged.contains("10.10.ops.software.nokia.com"));
        assert!(!flagged.contains("real.ops.software.nokia.com"));
        assert!(!flagged.contains("api-v2.upstox.com"));
    }

    #[test]
    fn low_confidence_needs_the_flood_threshold() {
        // 50% drop is not a flood; 0 drops is corroboration, not fabrication.
        let make = |rate_size: usize, rate_dropped: usize| FilterReport {
            families: vec![FamilyReport {
                template: "#.ops.software.nokia.com".to_string(),
                size: rate_size,
                dropped: rate_dropped,
                sources: vec!["anubis".to_string()],
            }],
            ..FilterReport::default()
        };
        let names = vec![Name {
            name: "9.9.ops.software.nokia.com".to_string(),
            sources: vec!["anubis".to_string()],
        }];
        assert!(
            !low_confidence_names(&names, &make(20, 10)).contains("9.9.ops.software.nokia.com"),
            "a 50% drop rate must not flag"
        );
        assert!(
            !low_confidence_names(&names, &make(20, 0)).contains("9.9.ops.software.nokia.com"),
            "zero drops must not flag"
        );
    }
}
