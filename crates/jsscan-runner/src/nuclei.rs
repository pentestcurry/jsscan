//! The post-crawl nuclei stage: which stored URLs are worth testing, and how the pass's
//! results become rows.
//!
//! The target list is the scan's own URL set, not this run's crawl output: a rescan skips
//! URLs it has already crawled, so the crawl can be nearly empty while the scan still holds
//! thousands of URLs worth testing.
//!
//! Two rules are inherited from the Go stage:
//!
//! - **A missing binary is not an empty result.** When nuclei is not installed the pass
//!   says so rather than returning zero findings, because "no vulnerabilities" and "we
//!   never looked" are different facts.
//! - **One finding per (template, host), with the raw match count kept beside it.** A WAF
//!   template firing on fourteen paths of one host is one finding and fourteen matches.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use jsscan_core::model::{HostRow, NucleiResultRow, NucleiSummary, UrlRow};
use jsscan_nuclei::{
    default_smart_options, scan_smart, Options, RunControl, ScanResult, SmartTarget,
};
use jsscan_store::Store;

/// Bounds the pass so a scan always completes; whatever nuclei streamed before the cutoff
/// is still saved. Ten minutes even under unlimited: an uncapped pass measured
/// 1,166 targets at rate-limit 50 and froze a scan for ~25 minutes with no
/// progress frames (2026-12-06) — the stage must end and say so.
pub const STAGE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Eight targets fit the stage with room for the per-group process starts.
pub const SMART_TARGET_CAP: usize = 8;

/// Paths that indicate an API/backend endpoint worth testing even when unverified.
const API_PATH_PATTERNS: [&str; 21] = [
    "/api/",
    "/v1/",
    "/v2/",
    "/v3/",
    "/graphql",
    "/admin",
    "/internal",
    "/auth",
    "/webhook",
    "/callback",
    "/oauth",
    "/sso",
    "/login",
    ".json",
    ".xml",
    "/swagger",
    "/openapi",
    "/health",
    "/ready",
    "/metrics",
    "/debug",
];

/// Run the stage with the real engine.
///
/// `cancelled` is the scan's own cancel token: the operator's Stop must reach
/// the nuclei watchdog (which kills the process group), not just the next
/// stage boundary. Before this was wired, Stop answered "stopping" and the
/// template groups kept spawning.
pub fn run_nuclei_pass(store: &Store, scan_id: &str, cancelled: Arc<AtomicBool>) -> usize {
    if !jsscan_nuclei::is_available() {
        eprintln!("nuclei binary not found — vulnerability scan skipped");
        return 0;
    }
    run_nuclei_pass_with(store, scan_id, cancelled, &mut |urls, options, control| {
        jsscan_nuclei::scan(urls, options, control)
    })
}

/// The injected engine, so the stage itself is testable without a binary on PATH.
pub type EngineRunner<'a> =
    dyn FnMut(&[String], &Options, &RunControl) -> Result<ScanResult, String> + 'a;

/// Run the stage with an injected engine.
pub fn run_nuclei_pass_with(
    store: &Store,
    scan_id: &str,
    cancelled: Arc<AtomicBool>,
    run: &mut EngineRunner<'_>,
) -> usize {
    let hosts = jsscan_store::load_hosts(store, scan_id).unwrap_or_default();
    let urls = jsscan_store::load_urls(store, scan_id).unwrap_or_default();
    let unlimited = jsscan_store::read_scan::load_scan_row(store, scan_id)
        .ok()
        .flatten()
        .map(|scan| scan.options.unlimited)
        .unwrap_or(false);

    let targets = build_targets(&hosts, &urls);
    if targets.is_empty() {
        return 0;
    }

    // The per-group tag set already carries the high-signal checks; adding broad tags here
    // put the pass back out of budget.
    let mut options = default_smart_options();
    options.options.max_targets = SMART_TARGET_CAP;
    options.options.tags.clear();
    options.options.severities.clear();
    options.options.concurrency = 10;
    options.options.rate_limit = 50;
    options.options.timeout = 10;
    if unlimited {
        // Unlimited lifts the small smart cap, not the stage bound: the whole
        // prioritized set may run, but the timeout still ends the pass at ten
        // minutes and whatever streamed is saved with a coverage note.
        options.options.max_targets = 0;
    }

    let control = RunControl {
        cancelled,
        timeout: Some(STAGE_TIMEOUT),
    };

    let (result, stop) = scan_smart(
        &targets,
        &options,
        &control.cancelled,
        &mut |urls, group| run(urls, group, &control),
    );
    if let Some(stop) = stop {
        eprintln!("nuclei scan {scan_id}: {stop}");
    }
    if !result.errors.is_empty() {
        let shown: Vec<&str> = result.errors.iter().take(3).map(String::as_str).collect();
        eprintln!(
            "nuclei scan {scan_id}: {} issue(s): {}",
            result.errors.len(),
            shown.join(" | ")
        );
    }

    let (summary, rows) = collapse(&result);
    if let Err(error) = jsscan_store::write::save_nuclei(store, scan_id, &summary, &rows) {
        eprintln!("save nuclei results {scan_id}: {error}");
        return 0;
    }
    rows.len()
}

/// The scan's URL set, filtered and deduplicated into smart targets.
fn build_targets(hosts: &[HostRow], urls: &[UrlRow]) -> Vec<SmartTarget> {
    let mut tech_by_host: BTreeMap<&str, &[String]> = BTreeMap::new();
    let mut tls_valid: BTreeMap<&str, Option<bool>> = BTreeMap::new();
    for host in hosts {
        tech_by_host.insert(host.host.as_str(), host.tech_hints.as_slice());
        tls_valid.insert(host.host.as_str(), host.tls_valid);
    }

    let mut target_set: BTreeSet<String> = BTreeSet::new();
    let mut tech_by_url: BTreeMap<String, Vec<String>> = BTreeMap::new();

    // Verified URLs with a status nuclei can do something with.
    for url in urls {
        let usable = matches!(url.status_code, 200..=399 | 401 | 403 | 405 | 500);
        if usable {
            target_set.insert(url.url.clone());
            tech_by_url.insert(
                url.url.clone(),
                tech_by_host
                    .get(url.host.as_str())
                    .map(|hints| hints.to_vec())
                    .unwrap_or_default(),
            );
        }
    }

    // Plausible extracted JS routes, resolved against the host they came from.
    for url in urls {
        if url.kind != "route" || !url.unverified || !is_plausible_api_route(&url.url) {
            continue;
        }
        let full = if url.url.starts_with("http://") || url.url.starts_with("https://") {
            url.url.clone()
        } else {
            let scheme = if tls_valid.get(url.host.as_str()) == Some(&Some(false)) {
                "http"
            } else {
                "https"
            };
            format!("{scheme}://{}{}", url.host, url.url)
        };
        target_set.insert(full.clone());
        tech_by_url.insert(
            full,
            tech_by_host
                .get(url.host.as_str())
                .map(|hints| hints.to_vec())
                .unwrap_or_default(),
        );
    }

    // A host that answered 401/403 is worth a root probe even if no page was crawled.
    for host in hosts {
        if host.status != "alive_restricted" {
            continue;
        }
        let scheme = if host.tls_valid == Some(false) {
            "http"
        } else {
            "https"
        };
        let root = format!("{scheme}://{}/", host.host);
        target_set.insert(root.clone());
        tech_by_url.insert(root, host.tech_hints.clone());
    }

    target_set
        .into_iter()
        .map(|url| SmartTarget {
            host: extract_host(&url),
            tech_hints: tech_by_url.get(&url).cloned().unwrap_or_default(),
            url,
            priority: 0,
        })
        .collect()
}

/// One finding per (template, host); `matches` counts the raw results behind them.
fn collapse(result: &ScanResult) -> (NucleiSummary, Vec<NucleiResultRow>) {
    let mut rows: Vec<NucleiResultRow> = Vec::new();
    let mut severities: BTreeMap<String, i64> = BTreeMap::new();
    let mut tags: BTreeMap<String, i64> = BTreeMap::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut matches = 0i64;

    for finding in &result.results {
        matches += 1;
        let key = format!("{}\u{0}{}", finding.template_id, finding.host);
        if !seen.insert(key) {
            continue;
        }
        if !finding.severity.is_empty() {
            *severities.entry(finding.severity.clone()).or_insert(0) += 1;
        }
        for tag in &finding.tags {
            *tags.entry(tag.clone()).or_insert(0) += 1;
        }
        rows.push(NucleiResultRow {
            template_id: finding.template_id.clone(),
            template_name: finding.template.clone(),
            r#type: finding.kind.clone(),
            host: finding.host.clone(),
            matched_at: finding.matched_at.clone(),
            matcher_name: finding.matcher_name.clone(),
            extractor_results: finding.extractor_results.clone().unwrap_or_default(),
            ip: finding.ip.clone(),
            timestamp: finding.timestamp.clone(),
            curl_command: finding.curl_command.clone(),
            severity: finding.severity.clone(),
            tags: finding.tags.clone(),
            reference: finding.reference.clone(),
            description: finding.description.clone(),
        });
    }

    let summary = NucleiSummary {
        count: rows.len() as i64,
        matches,
        severities,
        tags,
    };
    (summary, rows)
}

fn is_plausible_api_route(url: &str) -> bool {
    let lower = url.to_lowercase();
    API_PATH_PATTERNS
        .iter()
        .any(|pattern| lower.contains(pattern))
}

/// The host of a URL, without scheme, path or port — the Go helper's exact rules.
fn extract_host(raw: &str) -> String {
    let mut rest = raw;
    if let Some(stripped) = rest.strip_prefix("http://") {
        rest = stripped;
    } else if let Some(stripped) = rest.strip_prefix("https://") {
        rest = stripped;
    }
    if let Some(index) = rest.find('/') {
        rest = &rest[..index];
    }
    if let Some(index) = rest.find(':') {
        rest = &rest[..index];
    }
    rest.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::model::Options;
    use serde_json::json;

    fn temp_store(tag: &str) -> (Store, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "jsscan-nuclei-stage-{tag}-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("s1", &options).expect("scan");
        (store, path)
    }

    fn seed_url(store: &Store, url: &str, host: &str, status: i64, kind: &str, unverified: bool) {
        store
            .db()
            .execute(
                "INSERT INTO scan_urls (scan_id, host, url, status_code, kind, unverified)
                 VALUES ('s1', ?1, ?2, ?3, ?4, ?5)",
                (host, url, status, kind, unverified as i64),
            )
            .expect("url");
    }

    fn finding(template: &str, host: &str, severity: &str) -> jsscan_nuclei::Result {
        jsscan_nuclei::Result {
            template_id: template.to_string(),
            host: host.to_string(),
            severity: severity.to_string(),
            tags: vec!["tech".to_string()],
            ..jsscan_nuclei::Result::default()
        }
    }

    #[test]
    fn targets_come_from_usable_statuses_and_restricted_roots() {
        let hosts = vec![HostRow {
            host: "a.test".to_string(),
            status: "alive_restricted".to_string(),
            tech_hints: vec!["nginx".to_string()],
            ..HostRow::default()
        }];
        let urls = vec![
            UrlRow {
                host: "a.test".to_string(),
                url: "https://a.test/app".to_string(),
                status_code: 200,
                ..UrlRow::default()
            },
            UrlRow {
                host: "a.test".to_string(),
                url: "https://a.test/gone".to_string(),
                status_code: 404,
                ..UrlRow::default()
            },
            UrlRow {
                host: "a.test".to_string(),
                url: "/api/v1/users".to_string(),
                kind: "route".to_string(),
                unverified: true,
                ..UrlRow::default()
            },
        ];

        let targets = build_targets(&hosts, &urls);
        let urls: Vec<&str> = targets.iter().map(|target| target.url.as_str()).collect();

        assert!(urls.contains(&"https://a.test/app"), "{urls:?}");
        assert!(urls.contains(&"https://a.test/"), "the restricted root");
        assert!(
            urls.contains(&"https://a.test/api/v1/users"),
            "the plausible route is resolved: {urls:?}"
        );
        assert!(
            !urls.contains(&"https://a.test/gone"),
            "404 is not a target"
        );
        let root = targets
            .iter()
            .find(|target| target.url == "https://a.test/")
            .expect("root");
        assert_eq!(root.host, "a.test");
        assert_eq!(root.tech_hints, vec!["nginx"]);
    }

    #[test]
    fn a_route_without_tls_resolves_to_http() {
        let hosts = vec![HostRow {
            host: "plain.test".to_string(),
            status: "alive".to_string(),
            tls_valid: Some(false),
            ..HostRow::default()
        }];
        let urls = vec![UrlRow {
            host: "plain.test".to_string(),
            url: "/graphql".to_string(),
            kind: "route".to_string(),
            unverified: true,
            ..UrlRow::default()
        }];

        let targets = build_targets(&hosts, &urls);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].url, "http://plain.test/graphql");
    }

    #[test]
    fn one_finding_per_template_and_host_keeps_the_match_count() {
        let (store, path) = temp_store("collapse");
        seed_url(&store, "https://a.test/app", "a.test", 200, "page", false);

        let seen_targets: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
        let written =
            run_nuclei_pass_with(&store, "s1", Default::default(), &mut |urls, _options, _control| {
            seen_targets.borrow_mut().extend(urls.iter().cloned());
            Ok(ScanResult {
                results: vec![
                    finding("waf-detect", "a.test", "info"),
                    finding("waf-detect", "a.test", "info"),
                    finding("exposed-panel", "a.test", "medium"),
                ],
                ..ScanResult::default()
            })
        });

        assert_eq!(seen_targets.borrow().len(), 1);
        assert_eq!(written, 2, "two distinct findings");
        let rows = jsscan_store::load_nuclei(&store, "s1").expect("rows");
        assert_eq!(rows.len(), 2);

        let summary_json: String = store
            .db()
            .query_row("SELECT nuclei_json FROM scans WHERE id='s1'", [], |row| {
                row.get(0)
            })
            .expect("summary");
        let summary: NucleiSummary = serde_json::from_str(&summary_json).expect("json");
        assert_eq!(summary.count, 2);
        assert_eq!(summary.matches, 3, "three raw matches behind two findings");
        assert_eq!(summary.severities.get("medium"), Some(&1));
        assert_eq!(summary.tags.get("tech"), Some(&2));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_scan_with_no_usable_urls_runs_nothing() {
        let (store, path) = temp_store("empty");
        let mut called = false;
        let written = run_nuclei_pass_with(&store, "s1", Default::default(), &mut |_, _, _| {
            called = true;
            Ok(ScanResult::default())
        });
        assert_eq!(written, 0);
        assert!(!called, "no targets means no process");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_host_helper_drops_scheme_path_and_port() {
        assert_eq!(extract_host("https://a.test:8443/x"), "a.test");
        assert_eq!(extract_host("http://a.test"), "a.test");
        assert_eq!(extract_host("a.test/x"), "a.test");
    }
}
