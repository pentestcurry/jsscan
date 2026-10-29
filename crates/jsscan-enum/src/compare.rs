//! Comparing sources against each other.
//!
//! This is how a hypothesis is tested: **exclusive names matter more than raw counts.**
//! A source that returns ten thousand names ninety percent of which every other source
//! also returns is adding almost nothing, and `only_this` is the number that says so.
//! That is why the report carries per-source `only_this`, a pairwise overlap matrix, and
//! a warning for a source whose exclusivity has collapsed.
//!
//! It is *not* a resolution check: a name here is "found by a source", not "resolves".
//! The resolve pass answers a different question (`resolve.rs`), and conflating the two
//! would report a corroborated fabrication as a corroborated host.
//!
//! Ported from `internal/enum/compare.go`. The Go version also runs the sources; this
//! takes their results, so the merge and the scoring — the part with the rules in it —
//! is testable without a network.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::normalize_domain;

/// One source's contribution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceResult {
    pub name: String,
    pub names: Vec<String>,
    pub error: Option<String>,
    pub duration_ms: u64,
}

/// One hypothesis result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceScore {
    pub name: String,
    pub unique: usize,
    pub only_this: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    /// Up to eight exclusive names — enough to eyeball, small enough to store.
    pub sample: Vec<String>,
}

/// A name and the sources that reported it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributedName {
    pub name: String,
    pub sources: Vec<String>,
}

/// The whole comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareResult {
    pub domain: String,
    pub union: usize,
    pub sources: Vec<SourceScore>,
    /// `"a|b"` → intersection size.
    pub overlap: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub elapsed_ms: u64,
    /// The merged union with per-name attribution, sorted by name.
    pub names: Vec<AttributedName>,
}

/// Merge and score already-collected source results.
pub fn compare(domain: &str, results: &[SourceResult]) -> Result<CompareResult, String> {
    let domain = normalize_domain(domain)
        .ok_or_else(|| format!("enum: {domain:?} is not a valid domain"))?;
    if results.is_empty() {
        return Err("enum: no sources to compare".to_string());
    }

    let mut buckets: Vec<(String, Vec<String>)> = Vec::with_capacity(results.len());
    for result in results {
        let mut names: Vec<String> = result.names.clone();
        names.sort();
        names.dedup();
        buckets.push((result.name.clone(), names));
    }

    let mut union_names: Vec<String> = Vec::new();
    for (_, names) in &buckets {
        union_names.extend(names.iter().cloned());
    }
    union_names.sort();
    union_names.dedup();

    // One map records which sources found each member of the union.
    let mut attribution: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (source, names) in &buckets {
        for name in names {
            attribution
                .entry(name.clone())
                .or_default()
                .push(source.clone());
        }
    }
    for sources in attribution.values_mut() {
        sources.sort();
    }

    // A single pass scores every source: a name in exactly one source is exclusive to it.
    let mut only_this: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for name in &union_names {
        let sources = attribution.get(name).cloned().unwrap_or_default();
        if sources.len() == 1 {
            only_this
                .entry(
                    buckets
                        .iter()
                        .map(|(source, _)| source.as_str())
                        .find(|source| **source == sources[0])
                        .unwrap_or(""),
                )
                .or_default()
                .push(name.clone());
        }
    }

    let mut scores: Vec<SourceScore> = Vec::with_capacity(buckets.len());
    for (index, (source, names)) in buckets.iter().enumerate() {
        let only = only_this.get(source.as_str()).cloned().unwrap_or_default();
        let sample: Vec<String> = only.iter().take(8).cloned().collect();
        scores.push(SourceScore {
            name: source.clone(),
            unique: names.len(),
            only_this: only.len(),
            error: results[index].error.clone(),
            duration_ms: results[index].duration_ms,
            sample,
        });
    }

    let mut overlap: BTreeMap<String, usize> = BTreeMap::new();
    for left in 0..buckets.len() {
        for right in (left + 1)..buckets.len() {
            let (left_names, right_names) = (&buckets[left].1, &buckets[right].1);
            let shared = left_names
                .iter()
                .filter(|name| right_names.binary_search(name).is_ok())
                .count();
            overlap.insert(format!("{}|{}", buckets[left].0, buckets[right].0), shared);
        }
    }

    // Most exclusive first, then by name: the ordering is the report's argument.
    scores.sort_by(|left, right| {
        right
            .only_this
            .cmp(&left.only_this)
            .then_with(|| left.name.cmp(&right.name))
    });

    let mut warnings: Vec<String> = Vec::new();
    for score in &scores {
        if score.unique > 20 && score.only_this * 10 < score.unique {
            warnings.push(format!(
                "{} adds almost no exclusive names ({}/{} only-this); likely redundant with other sources",
                score.name, score.only_this, score.unique
            ));
        }
    }

    let names = union_names
        .iter()
        .map(|name| AttributedName {
            name: name.clone(),
            sources: attribution.get(name).cloned().unwrap_or_default(),
        })
        .collect();

    Ok(CompareResult {
        domain,
        union: union_names.len(),
        sources: scores,
        overlap,
        warnings,
        elapsed_ms: 0,
        names,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(name: &str, names: &[&str]) -> SourceResult {
        SourceResult {
            name: name.to_string(),
            names: names.iter().map(|value| value.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn the_union_and_the_overlap_are_counted() {
        let result = compare(
            "Example.com",
            &[
                source("crtsh", &["a.example.com", "b.example.com"]),
                source("otx", &["b.example.com", "c.example.com"]),
            ],
        )
        .expect("compare");

        assert_eq!(result.domain, "example.com", "the domain is normalised");
        assert_eq!(result.union, 3);
        assert_eq!(result.overlap.get("crtsh|otx"), Some(&1));
    }

    #[test]
    fn exclusive_names_are_attributed_to_one_source() {
        let result = compare(
            "example.com",
            &[
                source("crtsh", &["a.example.com", "shared.example.com"]),
                source("otx", &["shared.example.com"]),
            ],
        )
        .expect("compare");

        let crtsh = result
            .sources
            .iter()
            .find(|s| s.name == "crtsh")
            .expect("crtsh");
        let otx = result
            .sources
            .iter()
            .find(|s| s.name == "otx")
            .expect("otx");
        assert_eq!(crtsh.only_this, 1);
        assert_eq!(otx.only_this, 0);
        assert_eq!(crtsh.sample, vec!["a.example.com"]);
    }

    #[test]
    fn a_name_in_two_sources_lists_both() {
        let result = compare(
            "example.com",
            &[
                source("crtsh", &["shared.example.com"]),
                source("otx", &["shared.example.com"]),
            ],
        )
        .expect("compare");

        assert_eq!(result.names.len(), 1);
        assert_eq!(result.names[0].sources, vec!["crtsh", "otx"]);
    }

    #[test]
    fn sources_are_sorted_by_exclusivity() {
        let result = compare(
            "example.com",
            &[
                source("broad", &["a.example.com"]),
                source("exclusive", &["x.example.com", "y.example.com"]),
            ],
        )
        .expect("compare");

        assert_eq!(result.sources[0].name, "exclusive");
        assert_eq!(result.sources[1].name, "broad");
    }

    #[test]
    fn a_redundant_source_earns_a_warning() {
        // 21 names, one exclusive: 1*10 < 21, so the rule fires.
        let names: Vec<String> = (0..20)
            .map(|index| format!("shared{index}.example.com"))
            .collect();
        let mut broad = names.clone();
        broad.push("only.example.com".to_string());

        let mut other = SourceResult {
            name: "other".to_string(),
            names: names.clone(),
            ..Default::default()
        };
        other.names.sort();

        let result = compare(
            "example.com",
            &[
                SourceResult {
                    name: "broad".to_string(),
                    names: broad,
                    ..Default::default()
                },
                other,
            ],
        )
        .expect("compare");

        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("broad")),
            "{:?}",
            result.warnings
        );
    }

    #[test]
    fn a_small_source_is_not_warned_about() {
        let result = compare(
            "example.com",
            &[source("small", &["a.example.com", "b.example.com"])],
        )
        .expect("compare");
        assert!(result.warnings.is_empty(), "under 20 names, no judgement");
    }

    #[test]
    fn an_invalid_domain_or_no_sources_is_an_error() {
        assert!(compare("not a domain", &[source("x", &[])]).is_err());
        assert!(compare("example.com", &[]).is_err());
    }
}
