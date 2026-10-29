//! The scan driver: group targets by template set, run one group at a time, keep what
//! finished.
//!
//! The one rule this module exists for: **a cancelled pass still returns its results.**
//! The Go version used to return `nil` on cancellation, which threw away every row the
//! completed groups had already produced — a timed-out stage therefore persisted nothing
//! and looked like it had never run. Here the partial result travels with the error, and
//! the coverage counters say how much of the plan was reached.
//!
//! The binary is not spawned here. `run` is injected, so grouping, capping, partial
//! results and coverage are all testable without nuclei on PATH; the process lives in the
//! runner.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::options::{extract_domain, Options, SmartOptions};
use crate::result::Result as Finding;
use crate::smart::{merge_tags, prioritize_targets, select_templates_for_tech, SmartTarget};

/// The outcome of a pass, with the coverage that makes "nothing found" distinguishable
/// from "never got there".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanResult {
    pub scan_id: String,
    pub domain: String,
    pub results: Vec<Finding>,
    pub errors: Vec<String>,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: i64,
    pub groups_total: usize,
    pub groups_started: usize,
    pub groups_done: usize,
    pub targets_total: usize,
    pub targets_started: usize,
    pub targets_done: usize,
}

/// Run one template group. Returns the group's own result, or why it could not run.
pub type GroupRunner<'a> = dyn FnMut(&[String], &Options) -> Result<ScanResult, String> + 'a;

/// Run a pass with smart targeting.
///
/// Returns the result and, when the pass was cut short, the reason. The result is always
/// present: a cancellation between groups keeps every completed group's findings, which is
/// the difference between a partial answer and no answer.
pub fn scan_smart(
    targets: &[SmartTarget],
    opts: &SmartOptions,
    cancelled: &AtomicBool,
    run: &mut GroupRunner<'_>,
) -> (ScanResult, Option<String>) {
    // Fallback: no smart targeting, or nothing to target. The result is the runner's own,
    // with no coverage to report — the same shape Go returns from `Scan`.
    if !opts.enable_smart_targeting || targets.is_empty() {
        let urls: Vec<String> = targets.iter().map(|target| target.url.clone()).collect();
        return match run(&urls, &opts.options) {
            Ok(result) => (result, None),
            Err(error) => (ScanResult::default(), Some(error)),
        };
    }

    let started = Instant::now();
    let started_at = jsscan_core::timeutil::now_rfc3339_nano();

    let mut ordered = prioritize_targets(targets);
    if opts.options.max_targets > 0 && ordered.len() > opts.options.max_targets {
        ordered.truncate(opts.options.max_targets);
    }
    let targets_total = ordered.len();

    // Group by the exact tag set: the point is to pay each process start once per set.
    let mut groups: std::collections::BTreeMap<String, Vec<SmartTarget>> =
        std::collections::BTreeMap::new();
    for target in ordered {
        let tags = if opts.tech_hints.is_empty() {
            select_templates_for_tech(&target.tech_hints)
        } else {
            select_templates_for_tech(&opts.tech_hints)
        };
        let tags = merge_tags(&tags, &opts.options.tags);
        groups.entry(tags.join(",")).or_default().push(target);
    }

    // Deterministic, largest-group-first order so a shared stage timeout does not
    // arbitrarily starve whole groups.
    let mut keys: Vec<String> = groups.keys().cloned().collect();
    keys.sort_by(|left, right| {
        groups[right]
            .len()
            .cmp(&groups[left].len())
            .then_with(|| left.cmp(right))
    });

    let mut results: Vec<Finding> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut groups_started = 0;
    let mut groups_done = 0;
    let mut targets_started = 0;
    let mut targets_done = 0;
    let mut stopped = false;

    for key in &keys {
        if cancelled.load(Ordering::Relaxed) {
            stopped = true;
            break;
        }
        let group = &groups[key];
        let urls: Vec<String> = group.iter().map(|target| target.url.clone()).collect();

        let mut group_options = opts.options.clone();
        group_options.tags = key
            .split(',')
            .filter(|tag| !tag.is_empty())
            .map(str::to_string)
            .collect();

        groups_started += 1;
        targets_started += group.len();

        match run(&urls, &group_options) {
            // A group that could not run is an error, not a completed group: counting it
            // as done would overstate the coverage.
            Err(error) => errors.push(error),
            Ok(result) => {
                groups_done += 1;
                targets_done += group.len();
                results.extend(result.results);
                errors.extend(result.errors);
            }
        }
    }

    let finished_at = jsscan_core::timeutil::now_rfc3339_nano();
    let scan_result = ScanResult {
        scan_id: format!("nuclei-smart-{}", unix_nanos()),
        domain: extract_domain(
            &targets
                .iter()
                .map(|target| target.url.clone())
                .collect::<Vec<_>>(),
        ),
        results,
        errors,
        started_at,
        finished_at,
        duration_ms: started.elapsed().as_millis() as i64,
        groups_total: keys.len(),
        groups_started,
        groups_done,
        targets_total,
        targets_started,
        targets_done,
    };

    if stopped {
        // The partial result travels with the error so the caller can persist what the
        // completed groups produced before reporting the stage as cut short.
        return (scan_result, Some("cancelled".to_string()));
    }
    (scan_result, None)
}

/// Milliseconds-resolution id; the Go original uses UnixNano, and uniqueness within a
/// process is all this needs.
fn unix_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::default_smart_options;

    fn target(url: &str, host: &str, tech: &str) -> SmartTarget {
        SmartTarget {
            url: url.to_string(),
            host: host.to_string(),
            tech_hints: vec![tech.to_string()],
            priority: 0,
        }
    }

    fn finding(template_id: &str, host: &str) -> Finding {
        Finding {
            template_id: template_id.to_string(),
            host: host.to_string(),
            matched_at: format!("https://{host}/"),
            ..Finding::default()
        }
    }

    #[test]
    fn a_cancelled_pass_keeps_the_results_it_already_produced() {
        let cancelled = AtomicBool::new(false);
        let mut calls = 0;
        let mut run = |_: &[String], _: &Options| {
            calls += 1;
            // Cancel from inside the group so the check at the top of the next iteration
            // is what stops the scan.
            cancelled.store(true, Ordering::Relaxed);
            Ok(ScanResult {
                results: vec![finding("test-template", "a.example.com")],
                ..ScanResult::default()
            })
        };

        let targets = vec![
            target("https://a.example.com", "a.example.com", "nginx"),
            target("https://b.example.com", "b.example.com", "apache"),
        ];
        let (result, error) = scan_smart(&targets, &default_smart_options(), &cancelled, &mut run);

        assert!(error.is_some(), "a cut-short pass reports why");
        assert_eq!(result.results.len(), 1, "the partial result survives");
        assert_eq!(result.results[0].template_id, "test-template");
        assert_eq!(calls, 1, "the loop stops once the pass is cancelled");
    }

    #[test]
    fn an_already_cancelled_pass_still_returns_a_result() {
        let cancelled = AtomicBool::new(true);
        let mut run = |_: &[String], _: &Options| {
            panic!("nuclei ran despite an already-cancelled pass");
        };
        let targets = vec![target("https://a.example.com", "a.example.com", "nginx")];

        let (result, error) = scan_smart(&targets, &default_smart_options(), &cancelled, &mut run);

        assert!(error.is_some());
        assert_eq!(result.groups_total, 1, "the plan is still reported");
        assert_eq!(result.groups_started, 0);
    }

    #[test]
    fn the_coverage_counts_the_groups_that_completed() {
        let cancelled = AtomicBool::new(false);
        let mut run = |_: &[String], _: &Options| Ok(ScanResult::default());
        let targets = vec![
            target("https://a.example.com", "a.example.com", "nginx"),
            target("https://b.example.com", "b.example.com", "apache"),
        ];

        let (result, error) = scan_smart(&targets, &default_smart_options(), &cancelled, &mut run);

        assert!(error.is_none());
        assert_eq!(result.groups_total, 2);
        assert_eq!(result.groups_done, 2);
        assert_eq!(result.targets_total, 2);
        assert_eq!(result.targets_done, 2);
    }

    #[test]
    fn the_coverage_stops_where_the_pass_was_cut() {
        let cancelled = AtomicBool::new(false);
        let mut run = |_: &[String], _: &Options| {
            cancelled.store(true, Ordering::Relaxed);
            Ok(ScanResult::default())
        };
        let targets = vec![
            target("https://a.example.com", "a.example.com", "nginx"),
            target("https://b.example.com", "b.example.com", "apache"),
        ];

        let (result, error) = scan_smart(&targets, &default_smart_options(), &cancelled, &mut run);

        assert!(error.is_some());
        assert_eq!(result.groups_total, 2, "both groups were planned");
        assert_eq!(result.groups_started, 1);
        assert_eq!(result.groups_done, 1);
        assert_eq!(result.targets_started, 1);
        assert_eq!(result.targets_done, 1);
    }

    #[test]
    fn a_failed_group_is_an_error_not_a_completed_group() {
        let cancelled = AtomicBool::new(false);
        let mut run = |urls: &[String], _: &Options| {
            if urls[0].contains("bad") {
                Err("nuclei not found in PATH".to_string())
            } else {
                Ok(ScanResult::default())
            }
        };
        let targets = vec![
            target("https://bad.example.com", "bad.example.com", "nginx"),
            target("https://good.example.com", "good.example.com", "apache"),
        ];

        let (result, error) = scan_smart(&targets, &default_smart_options(), &cancelled, &mut run);

        assert!(error.is_none(), "the pass itself completed");
        assert_eq!(result.groups_done, 1);
        assert_eq!(result.groups_started, 2);
        assert_eq!(result.targets_done, 1);
        assert_eq!(result.errors.len(), 1);
    }

    #[test]
    fn the_target_cap_drops_the_lowest_priority_targets() {
        let cancelled = AtomicBool::new(false);
        let seen: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
        let mut run = |urls: &[String], _: &Options| {
            seen.borrow_mut().extend(urls.iter().cloned());
            Ok(ScanResult::default())
        };
        let mut opts = default_smart_options();
        opts.options.max_targets = 1;
        let targets = vec![
            target("https://a.example.com/about", "a.example.com", "nginx"),
            target("https://a.example.com/", "a.example.com", "nginx"),
        ];

        let (result, _) = scan_smart(&targets, &opts, &cancelled, &mut run);

        assert_eq!(result.targets_total, 1);
        assert_eq!(
            seen.borrow().as_slice(),
            ["https://a.example.com/"],
            "the root outranks /about, so it survives the cap"
        );
    }

    #[test]
    fn user_tags_are_merged_into_every_group() {
        let cancelled = AtomicBool::new(false);
        let mut seen_tags: Vec<Vec<String>> = Vec::new();
        let mut run = |_: &[String], options: &Options| {
            seen_tags.push(options.tags.clone());
            Ok(ScanResult::default())
        };
        let mut opts = default_smart_options();
        opts.options.tags = vec!["CVE".to_string()];
        let targets = vec![target("https://a.example.com", "a.example.com", "nginx")];

        scan_smart(&targets, &opts, &cancelled, &mut run);

        assert_eq!(seen_tags.len(), 1);
        assert!(
            seen_tags[0].contains(&"cve".to_string()),
            "the operator's tag is lowercased and kept: {:?}",
            seen_tags[0]
        );
        assert!(seen_tags[0].contains(&"misconfiguration".to_string()));
    }
}
