//! Scope marking and the host summary.
//!
//! Ported from `ApplyHostExclusions`, `ApplyURLExclusions`,
//! `markUnscannedURLs` and `hostSummary` in `internal/platform`.
//!
//! Marking never removes a row. The flags are what the UI renders — a host the
//! operator excluded is still shown, greyed out, because a reader needs to know
//! it was seen and deliberately skipped. Quietly dropping rows would make a scan
//! look like it missed them.

use jsscan_core::model::{HostRow, HostSummary};

/// The hosts of `hosts` that the derived published scope excludes, as a
/// plain exclusion list (ready to union with the operator's own).
///
/// Derivation is traffic-monotonic and read-only: it classifies the rows a
/// scan already holds, so a scan that ran before its record was derived
/// still shows the boundary the record publishes. An empty derivation
/// (nothing machine-readable in the record) excludes nothing — "empty
/// scope" means proceed, never exclude everything.
pub fn derived_exclusions(
    domain: &str,
    hosts: &[jsscan_core::model::HostRow],
    record: Option<&jsscan_vdp::Record>,
) -> Vec<String> {
    let Some(record) = record else {
        return Vec::new();
    };
    let scope = jsscan_vdp::derive_host_scope(record, domain);
    if scope.empty() {
        return Vec::new();
    }
    let names: Vec<String> = hosts.iter().map(|host| host.host.clone()).collect();
    let (_kept, excluded) = scope.classify_hosts(domain, &names);
    excluded
}

/// Mark hosts matched by the operator's exclusion list.
///
/// The match is exact on the lowercased host: an exclusion of `a.example.com`
/// does not cover `b.a.example.com`. That is the Go behaviour and it is
/// deliberate — a subtree is written as the hosts it contains, not guessed.
pub fn apply_host_exclusions(hosts: Vec<HostRow>, exclude: &[String]) -> Vec<HostRow> {
    use std::collections::HashSet;

    let excluded: HashSet<String> = exclude
        .iter()
        .map(|host| host.trim().to_lowercase())
        .filter(|host| !host.is_empty())
        .collect();

    hosts
        .into_iter()
        .map(|mut host| {
            if excluded.contains(&host.host.to_lowercase()) {
                host.out_of_scope = true;
            }
            host
        })
        .collect()
}

/// Compute the count-level summary from already-marked host rows.
///
/// The same rows and the same semantics the URL scope read uses, so the two can
/// never disagree about how many hosts are alive and in scope.
pub fn host_summary(hosts: &[HostRow]) -> HostSummary {
    let mut summary = HostSummary::default();

    for host in hosts {
        summary.total += 1;
        if host.out_of_scope {
            summary.out_of_scope += 1;
        }
        if !host.status.is_empty() {
            *summary.by_status.entry(host.status.clone()).or_insert(0) += 1;
        }
        if host.status == "alive" {
            summary.alive_total += 1;
            if host.out_of_scope {
                summary.alive_out_of_scope += 1;
            } else {
                summary.alive_in_scope += 1;
            }
        }
    }

    summary
}
