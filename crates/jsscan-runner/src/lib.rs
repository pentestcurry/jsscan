//! Executing a scan: create, crawl, scan, store.
//!
//! The first module that touches all three contracts at once — the store's write path,
//! the scan lifecycle, and the crawl loop — so it is also the first place where a
//! disagreement between them shows up as something other than a compile error.
//!
//! Two decisions worth the words:
//!
//! - **The status is set to `Done` only after the writes are flushed.** A scan marked
//!   done with rows still buffered reads as an empty scan to every reader, and the
//!   dashboard cannot tell that from a clean target.
//! - **Rows are built through serde, not struct literals.** `SecretRow` and `Options`
//!   carry fields this module has no opinion about; naming only the ones it sets means
//!   a field added to the model later cannot silently take a wrong default here.
//!
//! The fetch is injected, so the whole pipeline is testable without a network — which
//! is the only reason any of this has been verified at all.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use jsscan_core::model::{Options, SecretRow, Status};
use jsscan_crawl::budget::{BodyBudget, Cap};
use jsscan_crawl::fetch::Fetched;
use jsscan_crawl::frontier::{Frontier, FrontierItem};
use jsscan_crawl::scan::scan_body;
use jsscan_store::Store;
use serde_json::json;

/// What a scan needs from the request.
#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub domain: String,
    pub max_requests: u64,
    /// Run the passive sources before crawling. Off by default: it spends four API
    /// calls, and a scan that did not ask for enumeration should not pay for them.
    pub enumerate: bool,
    /// The authenticated identity for the auth-diff pass. **Headers only** for now:
    /// Go's config also carries form login and token refresh, and a token that expires
    /// mid-scan would silently make every later comparison anonymous-vs-anonymous.
    pub auth_headers: Vec<(String, String)>,
    /// The second identity. Empty means the default comparison, authenticated against
    /// anonymous.
    pub second_headers: Vec<(String, String)>,
    /// Ask the public archive for the bundles this domain used to serve. Off unless the
    /// scan opted in.
    pub archived_bundles: bool,
}

/// The result of running one scan.
#[derive(Debug, Clone, Default)]
pub struct ScanReport {
    pub scan_id: String,
    pub pages: usize,
    pub secrets: usize,
    pub urls: usize,
    /// Unverified route candidates extracted from JavaScript.
    pub routes: usize,
    /// Query and body parameters bound to requests in JavaScript.
    pub params: usize,
    /// Passive signal findings (headers, cookies, WAF, body shape).
    pub findings: usize,
    /// Config paths requested by the probe pass.
    pub probes: usize,
    /// Export→import bindings resolved from the fetched modules.
    pub module_bindings: usize,
    /// Original identifiers persisted from source maps.
    pub source_names: usize,
    /// Lazy chunks fetched after the crawl.
    pub chunks: usize,
    /// Archived bundle captures analysed (only when the scan opted in).
    pub archived: usize,
    pub evidence: usize,
    pub authdiff: usize,
    /// Verdicts written by the opt-in verification stage.
    pub verified: usize,
    /// Nuclei findings stored by the post-crawl pass.
    pub nuclei: usize,
}

/// Run a scan whose pages come from `fetch`.
pub fn run_scan<F>(
    store: &Store,
    scan_id: &str,
    options: &ScanOptions,
    seeds: &[String],
    mut fetch: F,
) -> anyhow_like::Result<ScanReport>
where
    F: FnMut(&str) -> std::io::Result<Fetched> + Send,
{
    // The anonymous crawl does not need to set headers; the auth-diff replay does. The
    // wrapper keeps every existing caller and test on the simple signature while the
    // body below takes the one that can carry a credential.
    run_scan_with_auth(store, scan_id, options, seeds, |url, _headers| fetch(url))
}

/// Run a scan whose fetch can carry request headers.
///
/// The crawl itself always passes an empty header list — a scan crawls anonymously even
/// when it has credentials, because the credentialed requests belong to the auth-diff
/// comparison and sending them during the crawl would change what the crawl sees.
pub fn run_scan_with_auth<F>(
    store: &Store,
    scan_id: &str,
    options: &ScanOptions,
    seeds: &[String],
    fetch: F,
) -> anyhow_like::Result<ScanReport>
where
    F: FnMut(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send,
{
    run_pipeline(
        store,
        scan_id,
        options,
        seeds,
        None,
        &live::system_resolve,
        Arc::new(AtomicBool::new(false)),
        fetch,
        |_, _, _, _| Err(std::io::Error::other("no POST transport")),
    )
}

/// Run a scan whose fetch can carry headers and whose auth stage can POST.
pub fn run_scan_with_post<F, P>(
    store: &Store,
    scan_id: &str,
    options: &ScanOptions,
    seeds: &[String],
    fetch: F,
    post: P,
) -> anyhow_like::Result<ScanReport>
where
    F: FnMut(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send,
    P: Fn(&str, &str, &[(String, String)], &[u8]) -> std::io::Result<Fetched>
        + Send
        + Sync
        + 'static,
{
    run_pipeline(
        store,
        scan_id,
        options,
        seeds,
        None,
        &live::system_resolve,
        Arc::new(AtomicBool::new(false)),
        fetch,
        post,
    )
}

/// The same pipeline, reporting progress to a hub so an SSE or JSONL subscriber sees the
/// scan move instead of waiting for the terminal frame.
pub fn run_scan_with_hub<F>(
    store: &Store,
    scan_id: &str,
    options: &ScanOptions,
    seeds: &[String],
    hub: &hub::Hub,
    fetch: F,
) -> anyhow_like::Result<ScanReport>
where
    F: FnMut(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send,
{
    run_pipeline(
        store,
        scan_id,
        options,
        seeds,
        Some(hub),
        &live::system_resolve,
        Arc::new(AtomicBool::new(false)),
        fetch,
        |_, _, _, _| Err(std::io::Error::other("no POST transport")),
    )
}

/// The same pipeline with an injected liveness resolver. The production path uses the
/// system resolver; a test needs a fake one, because a real lookup of a `.test` name is a
/// lookup of nothing and would make the crawl's seed list depend on the test machine's DNS.
pub fn run_scan_with_resolver<F>(
    store: &Store,
    scan_id: &str,
    options: &ScanOptions,
    seeds: &[String],
    resolve: &(dyn Fn(&str) -> Vec<String> + Send + Sync),
    fetch: F,
) -> anyhow_like::Result<ScanReport>
where
    F: FnMut(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send,
{
    run_pipeline(
        store,
        scan_id,
        options,
        seeds,
        None,
        resolve,
        Arc::new(AtomicBool::new(false)),
        fetch,
        |_, _, _, _| Err(std::io::Error::other("no POST transport")),
    )
}

/// The same pipeline with a cancellation token. The queue owns the token; a stop request
/// flips it, the crawl loop notices, and the caller keeps whatever was persisted.
pub fn run_scan_cancellable<F>(
    store: &Store,
    scan_id: &str,
    options: &ScanOptions,
    seeds: &[String],
    hub: Option<&hub::Hub>,
    cancel: Arc<AtomicBool>,
    fetch: F,
) -> anyhow_like::Result<ScanReport>
where
    F: FnMut(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send,
{
    run_pipeline(
        store,
        scan_id,
        options,
        seeds,
        hub,
        &live::system_resolve,
        cancel,
        fetch,
        |_, _, _, _| Err(std::io::Error::other("no POST transport")),
    )
}

/// The cancellable pipeline with a POST transport for form login and token refresh.
#[allow(clippy::too_many_arguments)]
pub fn run_scan_cancellable_with_post<F, P>(
    store: &Store,
    scan_id: &str,
    options: &ScanOptions,
    seeds: &[String],
    hub: Option<&hub::Hub>,
    cancel: Arc<AtomicBool>,
    fetch: F,
    post: P,
) -> anyhow_like::Result<ScanReport>
where
    F: FnMut(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send,
    P: Fn(&str, &str, &[(String, String)], &[u8]) -> std::io::Result<Fetched>
        + Send
        + Sync
        + 'static,
{
    run_pipeline(
        store,
        scan_id,
        options,
        seeds,
        hub,
        &live::system_resolve,
        cancel,
        fetch,
        post,
    )
}

// The pipeline's knobs are flat on purpose: a context struct would move the same list
// one indirection away and make each wrapper build it.
#[allow(clippy::too_many_arguments)]
fn run_pipeline<F, P>(
    store: &Store,
    scan_id: &str,
    options: &ScanOptions,
    seeds: &[String],
    hub: Option<&hub::Hub>,
    resolve: &(dyn Fn(&str) -> Vec<String> + Send + Sync),
    cancel: Arc<AtomicBool>,
    mut fetch: F,
    post: P,
) -> anyhow_like::Result<ScanReport>
where
    F: FnMut(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send,
    P: Fn(&str, &str, &[(String, String)], &[u8]) -> std::io::Result<Fetched>
        + Send
        + Sync
        + 'static,
{
    // Options carries many fields the runner does not set; serde fills the rest with
    // the same defaults the Go request decoder applies.
    let model_options: Options = serde_json::from_value(json!({
        "domain": options.domain,
        "sources": ["crawl"],
    }))
    .map_err(|error| error.to_string())?;
    // The row may already exist: `POST /api/scans` creates it, then hands the id to the
    // queue. Creating it twice hits the `scans.id` primary key, so creation is a
    // check-then-act here rather than an unconditional insert.
    if !store.scan_exists(scan_id).unwrap_or(false) {
        store
            .create_scan(scan_id, &model_options)
            .map_err(|error| error.to_string())?;
    }

    // The identity the crawl presents. A form login runs here — before robots and the
    // crawl — and its cookies/bearer ride every request; a refresh thread keeps the
    // bearer current. With no auth config this is exactly `options.auth_headers`.
    let post = Arc::new(post);
    let identity: Arc<std::sync::Mutex<Vec<(String, String)>>> =
        Arc::new(std::sync::Mutex::new(options.auth_headers.clone()));
    let _refresh_guard = prepare_auth(store, scan_id, Arc::clone(&identity), Arc::clone(&post));

    // Progress is persisted at most once a second and fanned out to any subscriber. The
    // first frame is emitted before the crawl so a dashboard that connected while the row
    // was queued paints movement immediately.
    let publisher = hub::Publisher::new(store, hub, scan_id);
    publisher.emit(
        "crawling",
        5,
        &format!("crawling {} in-scope host(s)", seeds.len()),
    );

    // A host's stated policy, fetched before anything else and applied to every
    // discovered link and every source-map fetch — **per host**. One policy shared
    // across a multi-host scan would apply one site's rules to another, which is the
    // direction of that mistake that actually breaks a promise.
    //
    // The robots request is counted against the cap below: a "500 request" scan that
    // quietly sends 501 is the kind of arithmetic that makes a budget meaningless.
    let mut rules_by_host: std::collections::HashMap<String, Vec<jsscan_crawl::robots::Rule>> =
        std::collections::HashMap::new();
    let mut robots_requests: u64 = 0;

    for seed in seeds {
        let Ok(parsed) = url::Url::parse(seed) else {
            continue;
        };
        let Some(host) = parsed.host_str() else {
            continue;
        };
        if rules_by_host.contains_key(host) {
            continue;
        }

        robots_requests += 1;
        let origin = format!("{}://{host}", parsed.scheme());
        let identity_for_robots = identity
            .lock()
            .map(|headers| headers.clone())
            .unwrap_or_default();
        let rules = match fetch(&format!("{origin}/robots.txt"), &identity_for_robots) {
            Ok(response) if response.status == 200 => {
                jsscan_crawl::robots::parse_policy(&String::from_utf8_lossy(&response.body))
            }
            _ => Vec::new(),
        };
        rules_by_host.insert(host.to_string(), rules);
    }

    // Enumeration is opt-in: it spends four API calls before the crawl starts, and a
    // scan that did not ask for it should not pay for them.
    //
    // The bodies are fetched *first*, then handed to the parsers, because the parsers
    // take an `Fn` while the scan's fetch is `FnMut`. Pre-fetching four URLs keeps the
    // borrowing trivial and has the side benefit that a source that fails costs nothing
    // extra: its body is simply absent from the map.
    let mut seeds: Vec<String> = seeds.to_vec();
    let seed_prefix_len = seeds.len();
    if options.enumerate && !options.domain.is_empty() {
        type Parse =
            fn(&str, &str, &dyn Fn(&str) -> Result<Vec<u8>, String>) -> Result<Vec<String>, String>;
        let sources: [(&str, &str, Parse); 6] = [
            (
                "hackertarget",
                jsscan_enum::sources::hackertarget::DEFAULT_ENDPOINT,
                jsscan_enum::sources::hackertarget::collect,
            ),
            (
                "wayback",
                jsscan_enum::sources::wayback::DEFAULT_ENDPOINT,
                jsscan_enum::sources::wayback::collect,
            ),
            (
                "anubis",
                jsscan_enum::sources::anubis::DEFAULT_ENDPOINT,
                jsscan_enum::sources::anubis::collect,
            ),
            (
                "urlscan",
                jsscan_enum::sources::urlscan::DEFAULT_ENDPOINT,
                jsscan_enum::sources::urlscan::collect,
            ),
            (
                "ct",
                jsscan_enum::sources::ct::DEFAULT_ENDPOINT,
                jsscan_enum::sources::ct::collect,
            ),
            (
                "certspotter",
                jsscan_enum::sources::certspotter::DEFAULT_ENDPOINT,
                jsscan_enum::sources::certspotter::collect,
            ),
        ];

        let mut bodies: std::collections::HashMap<String, Vec<u8>> =
            std::collections::HashMap::new();
        for (_, endpoint, _) in sources {
            let url = jsscan_enum::sources::build_url(endpoint, &options.domain);
            if let Ok(page) = fetch(&url, &[]) {
                if page.status == 200 {
                    bodies.insert(url.clone(), page.body);
                }
            }
        }

        // GitHub's search needs a bearer token, so its body is prefetched with the
        // headers and parsed through the same lookup as the unsigned sources. Without a
        // token there is no request at all — a missing credential is not a failure.
        let github_entry = if std::env::var("JSSCAN_GITHUB_TOKEN")
            .map(|token| !token.trim().is_empty())
            .unwrap_or(false)
        {
            let url = jsscan_enum::sources::github::search_url(&options.domain);
            let headers = jsscan_enum::sources::github::request_headers();
            if let Ok(page) = fetch(&url, &headers) {
                if page.status == 200 {
                    bodies.insert(url.clone(), page.body);
                }
            }
            Some(url)
        } else {
            None
        };

        let lookup = |url: &str| -> Result<Vec<u8>, String> {
            bodies
                .get(url)
                .cloned()
                .ok_or_else(|| format!("not fetched: {url}"))
        };

        let mut discovered = 0usize;
        let mut name_sources: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut source_raw_counts: BTreeMap<String, usize> = BTreeMap::new();
        if github_entry.is_some() {
            let signed = |url: &str, _headers: &[(String, String)]| lookup(url);
            if let Ok(names) = jsscan_enum::sources::github::collect(&options.domain, &signed) {
                for name in names {
                    if let Some(record) = jsscan_enum::normalize_subdomain(&name) {
                        if record.wildcard_parent.is_none() {
                            name_sources
                                .entry(record.name.clone())
                                .or_default()
                                .insert("github".to_string());
                            *source_raw_counts.entry("github".to_string()).or_default() += 1;
                            seeds.push(format!("https://{}/", record.name));
                            discovered += 1;
                        }
                    }
                }
            }
        }
        for (source, endpoint, parse) in sources {
            if let Ok(names) = parse(&options.domain, endpoint, &lookup) {
                for name in names {
                    if let Some(record) = jsscan_enum::normalize_subdomain(&name) {
                        if record.wildcard_parent.is_none() {
                            name_sources
                                .entry(record.name.clone())
                                .or_default()
                                .insert(source.to_string());
                            *source_raw_counts.entry(source.to_string()).or_default() += 1;
                            seeds.push(format!("https://{}/", record.name));
                            discovered += 1;
                        }
                    }
                }
            }
        }
        // The external enumerators run concurrently with each other and are bounded
        // per tool, so one slow or broken binary cannot hold up the rest. The list
        // lives on the scan row (the request's options), not on this in-memory job.
        let scan_row = jsscan_store::read_scan::load_scan_row(store, scan_id)
            .ok()
            .flatten();
        let external_tools = scan_row
            .as_ref()
            .map(|scan| scan.options.tools.clone())
            .unwrap_or_default();
        let unlimited = scan_row
            .as_ref()
            .map(|scan| scan.options.unlimited)
            .unwrap_or(false);
        for (source, names) in crate::tools::run_selected(
            &options.domain,
            &external_tools,
            std::time::Duration::from_secs(120),
        ) {
            let count = names.len();
            for name in names {
                if let Some(record) = jsscan_enum::normalize_subdomain(&name) {
                    if record.wildcard_parent.is_none() {
                        name_sources
                            .entry(record.name.clone())
                            .or_default()
                            .insert(source.clone());
                        *source_raw_counts.entry(source.clone()).or_default() += 1;
                        seeds.push(format!("https://{}/", record.name));
                        discovered += 1;
                    }
                }
            }
            eprintln!("enumeration: {source} contributed {count} name(s)");
        }
        // A source that generates names can inflate a run without bound. Only an
        // authoritative NXDOMAIN drops a candidate; a timeout or an empty answer keeps
        // it. `unlimited` lifts the pass, as in Go.
        let mut filter_report = jsscan_enum::fabricate::FilterReport::default();
        if !name_sources.is_empty() && !unlimited {
            let names: Vec<jsscan_enum::resolve::Name> = name_sources
                .iter()
                .map(|(name, sources)| jsscan_enum::resolve::Name {
                    name: name.clone(),
                    sources: sources.iter().cloned().collect(),
                })
                .collect();
            let (kept, report) = jsscan_enum::fabricate::filter_unresolvable(
                &names,
                &GuardedResolver,
                &jsscan_enum::fabricate::FilterOptions::default(),
            );
            if report.dropped > 0 {
                name_sources = kept
                    .iter()
                    .map(|name| {
                        (
                            name.name.clone(),
                            name.sources.iter().cloned().collect::<BTreeSet<String>>(),
                        )
                    })
                    .collect();
                seeds.truncate(seed_prefix_len);
                for name in &kept {
                    seeds.push(format!("https://{}/", name.name));
                }
                let shapes: Vec<String> = report
                    .families
                    .iter()
                    .take(3)
                    .map(|family| format!("{} ×{}", family.template, family.size))
                    .collect();
                let warning = format!(
                    "enum: dropped {} name(s) the resolver says do not exist ({} candidate(s) checked, {} unverified); shapes: {}",
                    report.dropped,
                    report.candidates,
                    report.unverified,
                    shapes.join(", ")
                );
                eprintln!("{warning}");
                let mut existing = store.warnings(scan_id).unwrap_or_default();
                if !existing.contains(&warning) {
                    existing.push(warning);
                    let _ = store.set_warnings(scan_id, Some(&existing));
                }
            }
            filter_report = report;
        }

        if !name_sources.is_empty() {
            let rows: Vec<(String, Vec<String>)> = name_sources
                .iter()
                .map(|(name, sources)| {
                    (
                        name.clone(),
                        sources.iter().cloned().collect::<Vec<String>>(),
                    )
                })
                .collect();
            match jsscan_store::merge_names(store, scan_id, &rows) {
                Ok(count) => eprintln!("enumeration: stored {count} name(s)"),
                Err(error) => eprintln!("enumerated names not stored: {error}"),
            }
        }
        // Duplicates are the crawl's problem, not the seed list's: the frontier
        // normalises and dedupes, and doing it twice would hide how many sources agreed.
        if discovered > 0 {
            // Resolution is the stage that turns names into hosts. It does not filter
            // here — a name that does not resolve is still worth crawling on a target
            // that sits behind a split-horizon resolver — but the counts say what the
            // list is made of, and `unverified` is deliberately separate from
            // `unresolved`. Resolve the unique discovered names, not the duplicate seed
            // list, so the budget is spent once per name.
            let names: Vec<jsscan_enum::resolve::Name> = name_sources
                .iter()
                .map(|(name, sources)| jsscan_enum::resolve::Name {
                    name: name.clone(),
                    sources: sources.iter().cloned().collect(),
                })
                .collect();

            let report = jsscan_enum::resolve::resolve_names(
                &names,
                &GuardedResolver,
                &jsscan_enum::resolve::ResolveOptions::default(),
            );
            eprintln!(
                "enumeration: {discovered} candidate names; {} resolve, {} do not, {} unverified",
                report.resolved, report.unresolved, report.unverified
            );

            let mut source_name_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut source_sole_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut confirmed = 0usize;
            let mut sole = 0usize;
            for sources in name_sources.values() {
                for source in sources {
                    *source_name_counts.entry(source.clone()).or_default() += 1;
                }
                if sources.len() >= 2 {
                    confirmed += 1;
                } else if sources.len() == 1 {
                    sole += 1;
                    for source in sources {
                        *source_sole_counts.entry(source.clone()).or_default() += 1;
                    }
                }
            }
            let mut summary = json!({
                "wildcarded": false,
                "counts": {
                    "collected": discovered,
                    "unique": name_sources.len(),
                    "confirmed": confirmed,
                    "sole": sole,
                    "dropped_unresolvable": filter_report.dropped,
                },
                "source_counts": source_raw_counts,
                "source_name_counts": source_name_counts,
                "source_sole_counts": source_sole_counts,
                "source_resolves": report.source_resolves,
                "source_totals": report.source_totals,
            });
            if filter_report.candidates > 0 {
                summary["dropped"] =
                    serde_json::to_value(&filter_report).unwrap_or(serde_json::Value::Null);
            }
            if let Err(error) = jsscan_store::set_enum_summary(store, scan_id, &summary) {
                eprintln!("enumeration summary not stored: {error}");
            }
        }
    }

    // Enumerators overlap heavily. Dedupe before liveness so the probe budget is spent
    // once per name and the live stage does not warn about thousands of duplicate seeds.
    seeds.sort();
    seeds.dedup();

    // The liveness stage runs before the crawl and writes the host rows: the crawl should
    // visit names that answer, and a catch-all vhost must be excluded here rather than
    // crawled and reported as hundreds of live pages.
    publisher.emit(
        "probing",
        50,
        &format!("live-checking {} hosts", seeds.len()),
    );
    let mut live_probes: u64 = 0;
    let live = {
        let mut probe = |url: &str| {
            live_probes += 1;
            fetch(url, &[])
        };
        let progress = |done: usize, total: usize| {
            let pct: i64 = 50 + (done * 45).checked_div(total).unwrap_or(0) as i64;
            publisher.emit("probing", pct, &format!("checked {done}/{total} hosts"));
        };
        crate::live::stage(
            store,
            scan_id,
            &options.domain,
            &seeds,
            resolve,
            &mut probe,
            &cancel,
            Some(&progress),
            Some(&publisher),
        )
        .map_err(|error| error.to_string())?
    };
    if cancel.load(std::sync::atomic::Ordering::Relaxed) {
        if let Err(error) = store.set_stopped_stage(scan_id, "probing") {
            eprintln!("stopped stage not stored: {error}");
        }
        if let Err(error) = store.set_status(
            scan_id,
            Status::Stopped,
            "stopped — partial live results kept",
        ) {
            eprintln!("scan status not stored: {error}");
        }
        publisher.stopped("stopped — partial live results kept");
        return Ok(ScanReport {
            scan_id: scan_id.to_string(),
            ..Default::default()
        });
    }
    publisher.emit(
        "probing",
        95,
        &format!(
            "alive={} dead={} no_http={}",
            live.counts.get("alive").copied().unwrap_or(0),
            live.counts.get("dead").copied().unwrap_or(0),
            live.counts.get("no_http").copied().unwrap_or(0)
        ),
    );
    let crawl_seeds: Vec<String> = if live.alive.is_empty() {
        seeds.to_vec()
    } else {
        live.alive
            .iter()
            .map(|host| format!("https://{host}/"))
            .collect()
    };

    let mut frontier = Frontier::new();
    for seed in &crawl_seeds {
        frontier.push(seed_item(seed)?);
    }

    let mut secrets = 0usize;
    let mut urls = 0usize;
    let mut route_rows = 0usize;
    let mut param_rows = 0usize;
    let mut finding_rows = 0usize;
    let mut probe_requests = 0usize;
    let mut source_names = 0usize;
    // Header findings are per host; the map is shared across the crawl.
    let mut signal_seen: std::collections::HashMap<String, ()> = std::collections::HashMap::new();
    // Root responses feed the config-probe fingerprint; the crawl discards bodies, so
    // this map is the only place the root's headers survive.
    let mut root_fingerprints = config_stage::RootFingerprints::default();
    // The module graph, joined after the crawl: an import can name a file the crawl has
    // not fetched yet, so resolution waits until every module is in hand.
    let mut module_exports: std::collections::HashMap<
        String,
        Vec<jsscan_crawl::module_binding::ModuleExport>,
    > = std::collections::HashMap::new();
    let mut module_imports: std::collections::HashMap<
        String,
        Vec<jsscan_crawl::module_binding::ModuleImport>,
    > = std::collections::HashMap::new();
    // The crawl's own host set: an absolute URL naming another host is a URL the
    // application mentions, not one of its routes.
    let scope_hosts: Vec<String> = seeds
        .iter()
        .filter_map(|seed| url::Url::parse(seed).ok())
        .filter_map(|parsed| parsed.host_str().map(|host| host.to_string()))
        .collect();
    // Maps are fetched after the crawl rather than inside it: the loop owns `fetch` for
    // its whole run, and a map is a second request that should not be able to change
    // what the crawl visits.
    let mut map_urls: Vec<String> = Vec::new();
    // Lazy chunks named by the bundles, fetched after the crawl.
    let mut chunk_urls: Vec<String> = Vec::new();
    // Cross-host scripts discovery drops; the opt-in pass fetches a bounded set after
    // the crawl has drained.
    let external_candidates: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
    // JavaScript that names or answers like a GraphQL endpoint. The probe runs after
    // the crawl, and only when the scan opted into active confirmation.
    let graphql_urls: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
    // `JSSCAN_TIMING=1` prints where a real crawl spends its time. A standalone timing
    // harness measures a fetch in isolation; only the crawl knows about the pages that
    // are slow because of their size, their host, or their timeout.
    let timing = std::env::var("JSSCAN_TIMING").is_ok();
    let samples: std::cell::RefCell<Vec<Sample>> = std::cell::RefCell::new(Vec::new());
    let crawl_identity = Arc::clone(&identity);
    let outcome = jsscan_crawl::engine::run_with(
        &mut frontier,
        &BodyBudget::new(),
        // What is left after the robots fetches: the cap counts every request the
        // scanner makes, not just pages.
        &Cap::new(
            options
                .max_requests
                .saturating_sub(robots_requests + live_probes)
                .max(1),
        ),
        &cancel,
        &mut {
            // The identity is read per request: a token refresh may replace the bearer
            // mid-crawl, and the next page must carry the new one.
            let mut timed = timed_fetch(&mut fetch, timing, &samples);
            let identity = Arc::clone(&crawl_identity);
            move |url: &str| {
                let headers = identity
                    .lock()
                    .map(|headers| headers.clone())
                    .unwrap_or_default();
                timed(url, &headers)
            }
        },
        |url, fetched| {
            let rules = rules_for(&rules_by_host, url);
            for candidate in jsscan_crawl::external::candidates(url, fetched) {
                external_candidates.borrow_mut().push(candidate);
            }
            jsscan_crawl::discover(url, fetched, rules, 0)
        },
        |url, fetched| {
            // Every page is scanned as it is fetched: the loop is the only holder of
            // the body, so this is the one place a finding can be made — and the only
            // place the response headers still exist, which is why the URL row is
            // written here rather than from the visits afterwards.
            root_fingerprints.observe(url, fetched);
            urls += store_url(store, scan_id, url, fetched);
            if jsscan_crawl::wasm::is_wasm_body(&fetched.body) {
                let wasm = wasm_stage::scan(store, scan_id, url, &fetched.body);
                secrets += wasm.secrets;
                route_rows += wasm.routes;
            } else {
                secrets += scan_and_store(store, scan_id, url, &fetched.body);
            }
            // Passive: no extra request is issued, so this runs for every response.
            finding_rows += crate::signals_stage::store_signals(
                store,
                scan_id,
                url,
                &fetched.headers,
                &fetched.body,
                &mut signal_seen,
            );

            let javascript = url.ends_with(".js")
                || fetched
                    .header("content-type")
                    .unwrap_or("")
                    .contains("javascript");
            if javascript {
                let body = String::from_utf8_lossy(&fetched.body);
                if jsscan_crawl::is_graphql_endpoint(url)
                    || jsscan_crawl::is_graphql_response(
                        &body,
                        fetched.header("content-type").unwrap_or(""),
                    )
                {
                    graphql_urls.borrow_mut().push(url.to_string());
                }
                let map =
                    jsscan_crawl::sourcemap::extract_source_map_url(&fetched.headers, &body, url);
                if !map.is_empty() {
                    map_urls.push(map);
                }
                // Routes the application names in its own code, stored unverified: the
                // server confirms them, the bundle only declares them.
                if let Some(host) = url::Url::parse(url)
                    .ok()
                    .and_then(|parsed| parsed.host_str().map(|host| host.to_string()))
                {
                    for chunk in crate::chunk_stage::collect_chunks(&body, url, &host) {
                        chunk_urls.push(chunk);
                    }
                }
                route_rows += crate::routes::store_routes(store, scan_id, url, &body, &scope_hosts);
                param_rows += crate::params::store_params(store, scan_id, url, &body);
                let (exports, imports) =
                    jsscan_crawl::module_binding::extract(fetched.body.as_slice());
                if !exports.is_empty() || !imports.is_empty() {
                    module_exports.insert(url.to_string(), exports);
                    module_imports.insert(url.to_string(), imports);
                }
            } else {
                // Inline <script> blocks on a page are code the browser runs, and often
                // hold the app's own API calls. The body is scanned as text for secrets
                // already; this reads the scripts for routes, parameters and modules,
                // attributed to the page that served them.
                let is_html = fetched
                    .header("content-type")
                    .unwrap_or("")
                    .contains("html");
                if is_html {
                    let body = String::from_utf8_lossy(&fetched.body);
                    for script in jsscan_crawl::html::extract_inline_scripts(&body)
                        .into_iter()
                        .take(50)
                    {
                        route_rows +=
                            crate::routes::store_routes(store, scan_id, url, &script, &scope_hosts);
                        param_rows += crate::params::store_params(store, scan_id, url, &script);
                        let (exports, imports) =
                            jsscan_crawl::module_binding::extract(script.as_bytes());
                        if !exports.is_empty() || !imports.is_empty() {
                            module_exports.insert(url.to_string(), exports);
                            module_imports.insert(url.to_string(), imports);
                        }
                    }
                }
            }
        },
    );

    if timing {
        report_timing(&samples.borrow());
    }

    // Evidence: what the target says about itself. Specs are probed after the crawl,
    // so a probe cannot change what the crawl visited, and only for the seed's own
    // origin — a spec belongs to the host that serves it.
    let mut evidence_rows = 0usize;
    if let Some(seed) = seeds.first() {
        if let Ok(parsed) = url::Url::parse(seed) {
            let base = format!(
                "{}://{}",
                parsed.scheme(),
                parsed.host_str().unwrap_or_default()
            );
            let host = parsed.host_str().unwrap_or_default().to_string();

            // Pre-fetch the probe paths, then hand the collector a pure lookup: its
            // adapter must be `Fn`, while the scan's fetch is `FnMut`.
            let mut bodies: std::collections::HashMap<String, (u16, Vec<u8>)> =
                std::collections::HashMap::new();
            for probe in jsscan_evidence::SPEC_PATHS {
                let url = format!("{base}{probe}");
                if let Ok(page) = fetch(&url, &[]) {
                    bodies.insert(url, (page.status, page.body));
                }
            }
            let mut adapter = |url: &str| -> Option<(u16, Vec<u8>)> { bodies.get(url).cloned() };
            let collected = jsscan_evidence::collect_openapi(&base, &host, &mut adapter);

            if !collected.rows.is_empty() {
                let fetched_at = jsscan_core::timeutil::now_rfc3339_nano();
                let rows: Vec<jsscan_store::write::EvidenceRow> = collected
                    .rows
                    .iter()
                    .map(|row| jsscan_store::write::EvidenceRow {
                        source: row.source.clone(),
                        host: row.host.clone(),
                        kind: row.kind.clone(),
                        url: row.url.clone(),
                        path: row.path.clone(),
                        method: row.method.clone(),
                        status_code: row.status_code as i64,
                        title: row.title.clone(),
                        detail: row.detail.clone(),
                        note: row.note.clone(),
                        fetched_at: fetched_at.clone(),
                    })
                    .collect();
                evidence_rows = rows.len();
                if let Err(error) = jsscan_store::write::insert_evidence(store, scan_id, &rows) {
                    eprintln!("evidence rows not stored: {error}");
                }
            }
        }
    }

    // Embedded originals. A map that carries `sourcesContent` hands over code that is
    // not in the bundle at all, and the finding must cite the original file — the map
    // URL is where we read it, not where it came from.
    for map_url in map_urls.iter().take(50) {
        let Ok(response) = fetch(map_url, &[]) else {
            continue;
        };
        let Some(payload) = jsscan_crawl::sourcemap::parse_payload(&response.body) else {
            continue;
        };
        // The original identifiers: a minified bundle calls everything a/b/c, and these
        // are the names the source used.
        if !payload.names.is_empty() {
            let host = url::Url::parse(map_url)
                .ok()
                .and_then(|parsed| parsed.host_str().map(|host| host.to_string()))
                .unwrap_or_default();
            let names = jsscan_crawl::cap_source_names(&payload.names);
            if let Err(error) =
                jsscan_store::insert_source_names(store, scan_id, &host, map_url, &names)
            {
                eprintln!("source names not stored: {error}");
            }
            source_names = names.len();
        }
        for (index, name) in payload.sources.iter().enumerate() {
            if let Some(content) = payload.content(index) {
                // Embedded: no request needed, and the finding cites the original.
                let original = jsscan_crawl::original_source_url(map_url, name);
                secrets += scan_and_store(store, scan_id, &original, content.as_bytes());
                route_rows +=
                    crate::routes::store_routes(store, scan_id, &original, content, &scope_hosts);
                param_rows += crate::params::store_params(store, scan_id, &original, content);
                let (exports, imports) = jsscan_crawl::module_binding::extract(content.as_bytes());
                if !exports.is_empty() || !imports.is_empty() {
                    module_exports.insert(original.clone(), exports);
                    module_imports.insert(original.clone(), imports);
                }
                continue;
            }

            // Not embedded. **Divergence from Go:** the Go crawl *enqueues* these as
            // crawl items with source "original-source", so they can also yield further
            // links; this fetches and scans them once, after the crawl. Same URLs, same
            // scope checks, fewer follow-on edges — recorded, not hidden.
            let reachable = jsscan_crawl::reachable_source_url(map_url, name);
            if reachable.is_empty() || reachable == *map_url {
                continue;
            }
            // Scope is checked here as well as inside `reachable_source_url`. The
            // duplication is deliberate: this is the last gate before a request leaves,
            // and "checked somewhere upstream" is how scope bugs happen.
            if !same_host(map_url, &reachable) {
                continue;
            }
            if !allowed_by_robots(&reachable, rules_for(&rules_by_host, &reachable)) {
                continue;
            }
            let Ok(source) = fetch(&reachable, &[]) else {
                continue;
            };
            if source.status == 200 {
                secrets += scan_and_store(store, scan_id, &reachable, &source.body);
                let text = String::from_utf8_lossy(&source.body).to_string();
                route_rows +=
                    crate::routes::store_routes(store, scan_id, &reachable, &text, &scope_hosts);
                param_rows += crate::params::store_params(store, scan_id, &reachable, &text);
                let (exports, imports) = jsscan_crawl::module_binding::extract(&source.body);
                if !exports.is_empty() || !imports.is_empty() {
                    module_exports.insert(reachable.clone(), exports);
                    module_imports.insert(reachable.clone(), imports);
                }
            }
        }
    }

    // Auth-diff: replay the scan's verified routes, once per identity. The crawl itself
    // went out anonymously, so this is the first time a credential is used — which is
    // exactly what makes the comparison mean something.
    //
    // The targets come from the store, not from this run's visits: a rescan skips pages it
    // has already crawled, and the comparison should still cover them. Scoring happens
    // before the cap, so an /admin route is never dropped in favour of a route that merely
    // happened to be visited first.
    let mut authdiff_rows = 0usize;
    let auth_headers_now = identity
        .lock()
        .map(|headers| headers.clone())
        .unwrap_or_default();
    if !auth_headers_now.is_empty() && !outcome.visits.is_empty() {
        let mut routes: Vec<jsscan_crawl::authdiff::Route> =
            jsscan_store::load_urls(store, scan_id)
                .unwrap_or_default()
                .into_iter()
                .filter(|row| !row.out_of_scope && !row.url.ends_with("/robots.txt"))
                .map(|row| jsscan_crawl::authdiff::Route {
                    host: row.host,
                    url: row.url,
                    method: row.method,
                    status_code: row.status_code,
                    unverified: row.unverified,
                })
                .collect();
        if routes.is_empty() {
            // Nothing stored yet (the store write is batched): compare this run's pages so
            // a first-ever scan is not silent just because its rows have not landed.
            routes = outcome
                .visits
                .iter()
                .filter(|visit| !visit.url.ends_with("/robots.txt"))
                .map(|visit| jsscan_crawl::authdiff::Route {
                    host: url::Url::parse(&visit.url)
                        .ok()
                        .and_then(|parsed| parsed.host_str().map(str::to_string))
                        .unwrap_or_default(),
                    url: visit.url.clone(),
                    method: "GET".to_string(),
                    status_code: 200,
                    unverified: false,
                })
                .collect();
        }

        let unlimited = jsscan_store::read_scan::load_scan_row(store, scan_id)
            .ok()
            .flatten()
            .map(|scan| scan.options.unlimited)
            .unwrap_or(false);
        let (targets, _replayable) = jsscan_crawl::authdiff::prioritise(
            &routes,
            jsscan_crawl::authdiff::auth_diff_limit(unlimited),
        );

        // The requester is the scan's own fetch, live: the confirmation step asks for a
        // URL the sweep only learns after the create, so a pre-fetched lookup cannot serve
        // it. The injected fetch is GET-only, which is why a write route's replay returns
        // `None` rather than a body it never sent — recorded as a limitation, not hidden.
        let mut requester =
            |request: &jsscan_crawl::authdiff::ReplayRequest<'_>| -> jsscan_crawl::authdiff::Response {
                if !request.method.eq_ignore_ascii_case("GET") {
                    return None;
                }
                match fetch(request.url, request.headers) {
                    Ok(page) => Some((
                        page.status,
                        page.header("content-type").unwrap_or("").to_string(),
                        page.body,
                    )),
                    Err(_) => None,
                }
            };

        authdiff_rows = replay_auth(
            store,
            scan_id,
            &targets,
            &auth_headers_now,
            &options.second_headers,
            &mut requester,
        );
    }

    // A stop request is honoured at a stage boundary: the crawl loop notices its token,
    // the partial data is already persisted, and the scan ends as stopped rather than
    // failed. "Stopped with partial data" and "no page could be fetched" are different
    // outcomes and must not share a status.
    if cancel.load(std::sync::atomic::Ordering::Relaxed) {
        if let Err(error) = jsscan_store::save_crawl_summary(store, scan_id, "mild") {
            eprintln!("crawl summary not stored: {error}");
        }
        if let Err(error) = store.set_stopped_stage(scan_id, "crawling") {
            eprintln!("stopped stage not stored: {error}");
        }
        if let Err(error) =
            store.set_status(scan_id, Status::Stopped, "stopped — partial crawl kept")
        {
            eprintln!("scan status not stored: {error}");
        }
        publisher.stopped("stopped — partial crawl kept");
        return Ok(ScanReport {
            scan_id: scan_id.to_string(),
            ..Default::default()
        });
    }

    // A scan that fetched nothing has not established that there is nothing to find.
    // Reporting it as done is the worst outcome available: it looks like good news.
    if outcome.visits.is_empty() {
        if let Some((url, message)) = outcome.errors.first() {
            let detail = format!("no page could be fetched ({url}: {message})");
            if let Err(error) = store.set_status(scan_id, Status::Error, &detail) {
                eprintln!("scan status not stored: {error}");
            }
            // The terminal frame is the queue's to publish: it is the layer that knows
            // whether this run was one of its jobs, and a second terminal frame would
            // close a subscriber that is about to be told the same thing again.
            return Err(detail);
        }
    }

    // The lazy chunks the bundles named. One level only: a chunk is fetched and analysed,
    // not followed further — a recorded divergence from Go, which enqueues them into the
    // crawl itself.
    let chunk_requests = if !cancel.load(std::sync::atomic::Ordering::Relaxed) {
        let fetched_chunks = chunk_stage::run(store, scan_id, &chunk_urls, |url| fetch(url, &[]));
        urls += fetched_chunks.urls;
        secrets += fetched_chunks.secrets;
        finding_rows += fetched_chunks.findings;
        route_rows += fetched_chunks.routes;
        param_rows += fetched_chunks.params;
        fetched_chunks.requested
    } else {
        0
    };

    // The archived bundles, only when the scan opted in: the archive kept code the site
    // removed, and a removed bundle is where a stale key still lives.
    let archived_bundles = if options.archived_bundles
        && !cancel.load(std::sync::atomic::Ordering::Relaxed)
        && !options.domain.is_empty()
    {
        let mut get = |url: &str, headers: &[(String, String)]| -> Result<(u16, Vec<u8>), String> {
            match fetch(url, headers) {
                Ok(fetched) => Ok((fetched.status, fetched.body)),
                Err(error) => Err(error.to_string()),
            }
        };
        let run = archive_stage::run(store, scan_id, &options.domain, &mut get);
        urls += run.urls;
        secrets += run.secrets;
        finding_rows += run.findings;
        route_rows += run.routes;
        param_rows += run.params;
        for warning in &run.warnings {
            eprintln!("archive: {warning}");
        }
        run.bundles
    } else {
        0
    };

    // The config-path probe runs after the crawl: nothing links to these files, so the
    // crawl cannot reach them, and the responses are analysed exactly like a fetched page.
    // Only a 200 is recorded — a 404 on `/.env` is not a finding.
    if !cancel.load(std::sync::atomic::Ordering::Relaxed) {
        let mut probe_hosts: Vec<String> = Vec::new();
        for visit in &outcome.visits {
            if let Some(host) = url::Url::parse(&visit.url)
                .ok()
                .and_then(|parsed| parsed.host_str().map(|host| host.to_string()))
            {
                if !probe_hosts.contains(&host) {
                    probe_hosts.push(host);
                }
            }
        }
        let probed = config_stage::run(store, scan_id, &probe_hosts, &root_fingerprints, |url| {
            fetch(url, &[])
        });
        urls += probed.urls;
        secrets += probed.secrets;
        finding_rows += probed.findings;
        route_rows += probed.routes;
        param_rows += probed.params;
        probe_requests = probed.requested;
    }

    // GraphQL: fingerprint first, introspect only a confirmed endpoint. The probe is
    // active, so it runs only when the scan asked for active confirmation; the identity
    // headers ride every request, so a credentialed endpoint answers.
    let confirm_signals = jsscan_store::read_scan::load_scan_row(store, scan_id)
        .ok()
        .flatten()
        .map(|scan| scan.options.confirm_signals)
        .unwrap_or(false);
    if confirm_signals && !cancel.load(std::sync::atomic::Ordering::Relaxed) {
        let endpoints = graphql_urls.borrow().clone();
        if !endpoints.is_empty() {
            let identity_now = identity
                .lock()
                .map(|headers| headers.clone())
                .unwrap_or_default();
            let report = crate::graphql_stage::run(
                store,
                scan_id,
                &endpoints,
                &identity_now,
                |method, url, headers, body| {
                    post(method, url, headers, body)
                        .map(|fetched| (fetched.status, fetched.body))
                        .map_err(|error| error.to_string())
                },
            );
            param_rows += report.params;
            finding_rows += report.findings;
            if !report.warnings.is_empty() {
                let mut warnings = store.warnings(scan_id).unwrap_or_default();
                warnings.extend(report.warnings);
                let _ = store.set_warnings(scan_id, Some(&warnings));
            }
        }
    }

    // The cross-host scripts discovery recorded but never fetched. Off by default: another
    // origin's assets are a wider blast radius than the target. The pass is bounded and,
    // with an allow-list, only the hosts the operator named are requested. When the option
    // is off the candidates are still recorded, so the URL list says what was seen.
    let external_options = jsscan_store::read_scan::load_scan_row(store, scan_id)
        .ok()
        .flatten()
        .map(|scan| scan.options)
        .unwrap_or_default();
    let external_targets = jsscan_crawl::external::select(
        &external_candidates.borrow(),
        &external_options.allowed_external_hosts,
        external_options.unlimited,
    );
    if external_options.fetch_external_scripts && !cancel.load(std::sync::atomic::Ordering::Relaxed)
    {
        for url in &external_targets {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let Ok(page) = fetch(url, &[]) else {
                continue;
            };
            if !jsscan_crawl::normalize::is_text_content(page.header("content-type").unwrap_or(""))
            {
                continue;
            }
            urls += store_url_as(store, scan_id, url, &page, "external-script", "js");
            secrets += scan_and_store(store, scan_id, url, &page.body);
            let body = String::from_utf8_lossy(&page.body);
            route_rows += crate::routes::store_routes(store, scan_id, url, &body, &scope_hosts);
            param_rows += crate::params::store_params(store, scan_id, url, &body);
        }
    } else if !external_targets.is_empty() {
        for url in &external_targets {
            urls += store_candidate_url(store, scan_id, url);
        }
    }

    // The post-crawl vulnerability pass runs over the scan's whole stored URL set, not just
    // this run's crawl output: a rescan skips pages it already has, and the scan can still
    // hold thousands of URLs worth testing. Off unless the process enabled it.
    // A scan can opt out of the vulnerability pass without losing its crawl.
    let skip_nuclei = jsscan_store::read_scan::load_scan_row(store, scan_id)
        .ok()
        .flatten()
        .map(|scan| scan.options.skip_nuclei)
        .unwrap_or(false);
    let nuclei_rows = if nuclei_stage_enabled() && !skip_nuclei {
        nuclei::run_nuclei_pass(store, scan_id)
    } else {
        0
    };

    if let Err(error) = jsscan_store::save_crawl_summary(store, scan_id, "mild") {
        eprintln!("crawl summary not stored: {error}");
    }

    let mut report = ScanReport {
        scan_id: scan_id.to_string(),
        ..Default::default()
    };
    report.pages = outcome.visits.len();
    report.secrets = secrets;
    report.evidence = evidence_rows;
    report.authdiff = authdiff_rows;
    report.urls = urls;
    report.routes = route_rows;
    report.params = param_rows;
    report.findings = finding_rows;
    report.probes = probe_requests;
    report.source_names = source_names;
    report.chunks = chunk_requests;
    report.archived = archived_bundles;

    // The one-hop export→import bindings the crawl resolved. They are facts the modules
    // stated, so they persist even when the run stopped early and the crawl is partial.
    let bindings = jsscan_crawl::module_binding::resolve(&module_exports, &module_imports);
    if !bindings.is_empty() {
        let rows: Vec<jsscan_store::ModuleExportRow> = bindings
            .iter()
            .map(|binding| jsscan_store::ModuleExportRow {
                host: url::Url::parse(&binding.source_url)
                    .ok()
                    .and_then(|parsed| parsed.host_str().map(|host| host.to_string()))
                    .unwrap_or_default(),
                source_url: binding.source_url.clone(),
                module_id: binding.module_id.clone(),
                exported_symbol: binding.exported_symbol.clone(),
                ref_url: binding.ref_url.clone(),
            })
            .collect();
        if let Err(error) = jsscan_store::insert_module_exports(store, scan_id, &rows) {
            eprintln!("module bindings not stored: {error}");
        } else {
            report.module_bindings = rows.len();
        }
    }
    report.nuclei = nuclei_rows;

    // Bodies are re-fetched? No: the loop discards them after extracting links, so the
    // scan runs over the visits' hashes only until the engine keeps the body. See the
    // debt note in docs/RUST_PORT.md — this is a real gap, not an omission in prose.
    let writer = jsscan_store::BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);

    writer.flush().map_err(|error| error.to_string())?;

    // Opt-in active verification runs after the writes are flushed and before the
    // terminal status, so the dashboard paints the final state in one frame. The switch
    // lives in the scan row, which is where the toggle writes it — see
    // `verify::verify_if_requested` for why it is not read from `options`.
    match verify::verify_if_requested(
        store,
        scan_id,
        &mut jsscan_crawl::probe::Prober::new(),
        &mut verify::GuardDialer,
    ) {
        Ok(checked) => report.verified = checked,
        // A failed probe pass is logged, not fatal: the scan's findings are already
        // stored, and "verification could not run" must not hide them.
        Err(error) => eprintln!("verify secrets {scan_id}: {error}"),
    }

    publisher.emit(
        "crawling",
        95,
        &format!(
            "urls={} js={} pages={} secrets={}",
            report.urls, report.pages, report.pages, report.secrets
        ),
    );

    store
        .set_status(scan_id, Status::Done, "")
        .map_err(|error| error.to_string())?;
    publisher.done("");
    Ok(report)
}

/// One fetch, as the timing report sees it.
#[derive(Debug, Clone)]
pub struct Sample {
    pub url: String,
    pub duration: std::time::Duration,
    pub size: usize,
    pub ok: bool,
    /// True when this request reused a pooled connection. A slow *reuse* means the
    /// pool is churning; a slow *open* is just a cold connection.
    pub reused: bool,
}

/// Wrap a fetch so each call's duration and size are recorded when timing is on.
fn timed_fetch<'a, F>(
    fetch: &'a mut F,
    timing: bool,
    samples: &'a std::cell::RefCell<Vec<Sample>>,
) -> impl FnMut(&str, &[(String, String)]) -> std::io::Result<Fetched> + 'a
where
    F: FnMut(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send,
{
    move |url: &str, headers: &[(String, String)]| {
        let start = std::time::Instant::now();
        let result = fetch(url, headers);
        if timing {
            let elapsed = start.elapsed();
            samples.borrow_mut().push(Sample {
                url: url.to_string(),
                duration: elapsed,
                size: result.as_ref().map(|page| page.body.len()).unwrap_or(0),
                ok: result.is_ok(),
                reused: jsscan_crawl::session::last_was_reuse(),
            });
        }
        result
    }
}

/// Print the distribution: mean, p50, p95, and the slowest five.
fn report_timing(samples: &[Sample]) {
    if samples.is_empty() {
        eprintln!("timing: no fetches");
        return;
    }

    let mut durations: Vec<std::time::Duration> =
        samples.iter().map(|sample| sample.duration).collect();
    durations.sort();

    let total: std::time::Duration = durations.iter().sum();
    let mean = total / durations.len() as u32;
    let p50 = durations[durations.len() / 2];
    let p95 = durations[(durations.len() * 95 / 100).min(durations.len() - 1)];
    let failures = samples.iter().filter(|sample| !sample.ok).count();
    let bytes: usize = samples.iter().map(|sample| sample.size).sum();
    let reuses = samples.iter().filter(|sample| sample.reused).count();

    eprintln!(
        "timing: {} fetches ({reuses} reused), {} failures, {:.1} MiB, mean {:?}, p50 {:?}, p95 {:?}, max {:?}",
        samples.len(),
        failures,
        bytes as f64 / (1024.0 * 1024.0),
        mean,
        p50,
        p95,
        durations[durations.len() - 1]
    );

    let mut slowest: Vec<&Sample> = samples.iter().collect();
    slowest.sort_by_key(|sample| std::cmp::Reverse(sample.duration));
    for sample in slowest.iter().take(5) {
        eprintln!(
            "  {:>9.1?}  {:>8} bytes  ok={}  {}  {}",
            sample.duration,
            sample.size,
            sample.ok,
            if sample.reused { "reuse" } else { "open " },
            sample.url
        );
    }
}

/// The login/refresh transport over the runner's POST seam.
struct PostTransport<P> {
    post: Arc<P>,
}

impl<P> jsscan_auth::Transport for PostTransport<P>
where
    P: Fn(&str, &str, &[(String, String)], &[u8]) -> std::io::Result<Fetched> + Send + Sync,
{
    fn send(
        &mut self,
        request: &jsscan_auth::HttpRequest,
    ) -> Result<jsscan_auth::HttpResponse, String> {
        let fetched = (self.post)(
            &request.method,
            &request.url,
            &request.headers,
            &request.body,
        )
        .map_err(|error| error.to_string())?;
        Ok(jsscan_auth::HttpResponse {
            status: fetched.status,
            headers: fetched.headers.headers.clone(),
            body: fetched.body,
        })
    }
}

/// Stops the refresh thread and waits for it when the scan ends.
struct RefreshGuard {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Run the form login from the stored config and start the refresh thread.
///
/// With no config this leaves the identity at `options.auth_headers` and returns `None`.
fn prepare_auth<P>(
    store: &Store,
    scan_id: &str,
    identity: Arc<std::sync::Mutex<Vec<(String, String)>>>,
    post: Arc<P>,
) -> Option<RefreshGuard>
where
    P: Fn(&str, &str, &[(String, String)], &[u8]) -> std::io::Result<Fetched>
        + Send
        + Sync
        + 'static,
{
    let value = jsscan_store::read_scan::load_scan_row(store, scan_id)
        .ok()
        .flatten()?
        .options
        .auth_config?;
    let mut auth: jsscan_auth::AuthConfig = serde_json::from_value(value).ok()?;
    let mut jar = jsscan_auth::PersistentCookieJar::new();
    jar.install(&auth.cookies);

    if auth.form_login.is_some() {
        let mut transport = PostTransport {
            post: Arc::clone(&post),
        };
        if let Err(error) = auth.login(&mut transport, &mut jar) {
            eprintln!("form login {scan_id}: {error}");
        }
    }
    let headers = auth.identity_headers(Some(&jar));
    if let Ok(mut current) = identity.lock() {
        *current = headers;
    }

    let refresh = auth.token_refresh.clone()?;
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread_identity = Arc::clone(&identity);
    let thread_post = Arc::clone(&post);
    let mut thread_auth = auth;
    let thread_scan_id = scan_id.to_string();
    let handle = std::thread::Builder::new()
        .name(format!("auth-refresh-{thread_scan_id}"))
        .spawn(move || {
            let interval = refresh.interval();
            loop {
                let mut transport = PostTransport {
                    post: Arc::clone(&thread_post),
                };
                if let Err(error) = refresh.refresh(&mut transport, &mut thread_auth) {
                    eprintln!("token refresh {thread_scan_id}: {error}");
                }
                let bearer = thread_auth.bearer_token.clone();
                if let Ok(mut headers) = thread_identity.lock() {
                    headers.retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
                    if !bearer.is_empty() {
                        headers.push(("Authorization".to_string(), format!("Bearer {bearer}")));
                    }
                }
                let mut waited = std::time::Duration::ZERO;
                while waited < interval && !thread_stop.load(Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    waited += std::time::Duration::from_millis(100);
                }
                if thread_stop.load(Ordering::Relaxed) {
                    return;
                }
            }
        })
        .ok()?;

    Some(RefreshGuard {
        stop,
        handle: Some(handle),
    })
}

/// The policy for a URL's host, or an empty one.
fn rules_for<'a>(
    rules_by_host: &'a std::collections::HashMap<String, Vec<jsscan_crawl::robots::Rule>>,
    url: &str,
) -> &'a [jsscan_crawl::robots::Rule] {
    url::Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(|host| host.to_string()))
        .and_then(|host| rules_by_host.get(&host))
        .map(|rules| rules.as_slice())
        .unwrap_or(&[])
}

/// Does the policy allow this URL's path?
fn allowed_by_robots(url: &str, rules: &[jsscan_crawl::robots::Rule]) -> bool {
    match url::Url::parse(url) {
        Ok(parsed) => jsscan_crawl::robots::allowed(parsed.path(), rules),
        // An unparseable URL is never requested, so the answer is immaterial.
        Err(_) => false,
    }
}

/// Do two URLs share a host?
fn same_host(left: &str, right: &str) -> bool {
    match (url::Url::parse(left), url::Url::parse(right)) {
        (Ok(left), Ok(right)) => left.host_str() == right.host_str(),
        _ => false,
    }
}

/// Resolution through the SSRF guard, so an enumerated name is looked up the same way
/// a crawl target would be.
struct GuardedResolver;

impl jsscan_enum::resolve::Resolver for GuardedResolver {
    fn lookup_host(&self, name: &str) -> jsscan_enum::resolve::Lookup {
        match jsscan_net::netguard::resolve_public(name) {
            Ok(addresses) if !addresses.is_empty() => {
                jsscan_enum::resolve::Lookup::Found(addresses)
            }
            Ok(_) => jsscan_enum::resolve::Lookup::Absent,
            // A failed lookup is not proof of absence.
            Err(_) => jsscan_enum::resolve::Lookup::Unknown,
        }
    }
}

fn seed_item(seed: &str) -> anyhow_like::Result<FrontierItem> {
    let url = url::Url::parse(seed).map_err(|error| error.to_string())?;
    Ok(FrontierItem {
        url: url.to_string(),
        host: url.host_str().unwrap_or_default().to_string(),
        scheme: url.scheme().to_string(),
        source: "seed".to_string(),
        depth: 0,
        priority: 20,
    })
}

/// Replay verified routes as two identities and store the verdicts.
///
/// The requester is injected, so this stage does not care how a request is made. Two rules
/// kept from the classifier's design: an empty primary identity produces nothing
/// (anonymous-vs-anonymous would flag the whole site), and a URL whose replays fail
/// produces nothing ("could not ask" is not "exposed").
///
/// A `potential_bac` is confirmed here by mutating its identifier, and the create/read
/// sweep runs after the pair loop. Both need the requester to answer requests the stage
/// only learns at runtime, which is why the caller must pass a live one rather than a
/// pre-fetched lookup.
pub fn replay_auth(
    store: &Store,
    scan_id: &str,
    targets: &[jsscan_crawl::authdiff::Route],
    auth_headers: &[(String, String)],
    second_headers: &[(String, String)],
    request: &mut jsscan_crawl::authdiff::Requester<'_>,
) -> usize {
    use jsscan_crawl::authdiff::{
        compare_with_confirmation, create_read_sweep, Replay, SweepContext, SECONDARY_IDENTITY,
        UNAUTHENTICATED,
    };

    if auth_headers.is_empty() || targets.is_empty() {
        return 0;
    }

    let second_identity = if second_headers.is_empty() {
        UNAUTHENTICATED
    } else {
        SECONDARY_IDENTITY
    };
    let observed = jsscan_crawl::observed::ObservedValues::collect(
        targets.iter().map(|route| route.url.as_str()),
    );

    let mut rows = Vec::new();
    for route in targets {
        let method = normalize_method(&route.method);
        let replay = Replay {
            url: route.url.clone(),
            method,
            ..Replay::default()
        };

        let Some(row) = compare_with_confirmation(
            &replay,
            auth_headers,
            second_headers,
            second_identity,
            &observed,
            request,
        ) else {
            // No pair is not a finding; "could not ask" is deliberately not a row.
            continue;
        };
        if row.verdict.is_empty() {
            continue;
        }
        rows.push(authdiff_row(&row, &route.host));
    }

    // The object-shaped check: create as A, read as B. Without a recorded body-shape
    // inventory the sweep sends `{}`, which is what Go does for an unknown shape; a
    // multipart route is skipped because its boundary cannot be invented.
    let shapes = std::collections::BTreeMap::new();
    let types = std::collections::BTreeMap::new();
    let context = SweepContext {
        auth_headers,
        second_headers,
        second_identity,
        observed: &observed,
        body_shapes: &shapes,
        body_types: &types,
    };
    let (sweep_rows, _stats) = create_read_sweep(targets, &context, request);
    for row in &sweep_rows {
        let fallback = targets
            .iter()
            .find(|route| route.url == row.url)
            .map(|route| route.host.as_str())
            .unwrap_or_default();
        rows.push(authdiff_row(row, fallback));
    }

    if rows.is_empty() {
        return 0;
    }
    if let Err(error) = jsscan_store::write::insert_authdiff(store, scan_id, &rows) {
        eprintln!("authdiff rows not stored: {error}");
    }
    rows.len()
}

fn normalize_method(method: &str) -> String {
    let trimmed = method.trim();
    if trimmed.is_empty() || trimmed == "?" {
        "GET".to_string()
    } else {
        trimmed.to_uppercase()
    }
}

fn authdiff_row(
    row: &jsscan_crawl::authdiff::DiffRow,
    fallback_host: &str,
) -> jsscan_store::write::AuthDiffRow {
    jsscan_store::write::AuthDiffRow {
        host: if row.host.is_empty() {
            fallback_host.to_string()
        } else {
            row.host.clone()
        },
        url: row.url.clone(),
        method: row.method.clone(),
        auth_status: row.auth_status as i64,
        unauth_status: row.unauth_status as i64,
        verdict: row.verdict.to_string(),
        note: row.note.clone(),
        second_id: row.second_id.clone(),
    }
}

/// Record one visited URL. The row is what the dashboard lists, so a crawl that does
/// not write it is a scan with no pages as far as every reader is concerned.
pub fn store_url(store: &Store, scan_id: &str, url: &str, fetched: &Fetched) -> usize {
    store_url_as(store, scan_id, url, fetched, "crawl", "page")
}

/// Record one fetched URL with an explicit source and kind.
pub fn store_url_as(
    store: &Store,
    scan_id: &str,
    url: &str,
    fetched: &Fetched,
    source: &str,
    kind: &str,
) -> usize {
    let host = url::Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(|host| host.to_string()))
        .unwrap_or_default();

    let Ok(row) = serde_json::from_value::<jsscan_core::model::UrlRow>(json!({
        "host": host,
        "url": url,
        "status_code": fetched.status,
        "content_type": fetched.header("content-type").unwrap_or(""),
        "kind": kind,
        "source": source,
    })) else {
        return 0;
    };

    let writer = jsscan_store::BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);
    if let Err(error) = writer.add_url(row) {
        eprintln!("page row not queued: {error}");
        return 0;
    }
    if let Err(error) = writer.flush() {
        eprintln!("page row not stored: {error}");
        return 0;
    }
    1
}

/// Record a cross-host script that was seen but not fetched.
fn store_candidate_url(store: &Store, scan_id: &str, url: &str) -> usize {
    let host = url::Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(|host| host.to_string()))
        .unwrap_or_default();
    let Ok(row) = serde_json::from_value::<jsscan_core::model::UrlRow>(json!({
        "host": host,
        "url": url,
        "status_code": 0,
        "content_type": "",
        "kind": "js",
        "source": "external-script",
    })) else {
        return 0;
    };
    let writer = jsscan_store::BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);
    if let Err(error) = writer.add_url(row) {
        eprintln!("external-script row not queued: {error}");
        return 0;
    }
    if let Err(error) = writer.flush() {
        eprintln!("external-script row not stored: {error}");
        return 0;
    }
    1
}

/// Scan one body and write its findings. Separated from `run_scan` so the write path
/// can be tested directly while the loop keeps its own tests.
pub fn scan_and_store(store: &Store, scan_id: &str, url: &str, body: &[u8]) -> usize {
    let hits = scan_body(url, body);
    if hits.is_empty() {
        return 0;
    }
    let writer = jsscan_store::BatchWriter::new(store.clone(), scan_id, 0, Duration::ZERO);
    let mut written = 0;
    let mut suppressed = 0usize;
    for hit in &hits {
        // A value that cannot authenticate (a publishable Stripe/Mapbox key, the
        // GA4 measurement secret) is not a finding. It still counts, so the
        // operator sees what the gate removed.
        if jsscan_secrets::is_public_by_design(hit.type_name, &hit.value).is_some() {
            suppressed += 1;
            continue;
        }
        let Ok(row) = serde_json::from_value::<SecretRow>(json!({
            "type": hit.type_name,
            "value": hit.value,
            "context": hit.context,
            "source_url": url,
            "line_number": hit.line_number,
            "severity": hit.severity,
            "description": hit.description,
            "entropy": hit.entropy,
            "confidence": hit.confidence,
            // Advisory only: a publishable or test key is meant to be in the
            // bundle, so the row says so. Severity is left exactly as detected.
            "note": jsscan_secrets::note_for(hit.type_name, &hit.value),
        })) else {
            continue;
        };
        if writer.add_secret(row).is_ok() {
            written += 1;
        }
    }
    if let Err(error) = writer.flush() {
        eprintln!("secret rows not stored for {url}: {error}");
        return 0;
    }
    if suppressed > 0 {
        let warning = format!(
            "{suppressed} public-by-design value(s) not stored as findings (publishable / GA4 measurement)"
        );
        let mut existing = store.warnings(scan_id).unwrap_or_default();
        if !existing.contains(&warning) {
            existing.push(warning);
            let _ = store.set_warnings(scan_id, Some(&existing));
        }
    }
    written
}

pub mod archive_stage;
pub mod chunk_stage;
pub mod config_stage;
/// A tiny result alias so this crate does not pull in a dependency for one type.
pub mod enumerate;
pub mod graphql_stage;
pub mod hub;
pub mod live;
pub mod nuclei;
pub mod params;
pub mod routes;
pub mod signals_stage;
pub mod supervisor;
pub mod tools;
pub mod verify;
pub mod wasm_stage;
pub use hub::{Hub, Publisher, StreamEvent, Subscription};
pub use supervisor::{Completion, Fetch, Job, Post, Queue};

/// Whether the post-crawl nuclei pass runs in this process.
///
/// **Off by default**, and deliberately not a per-scan option: a unit test of `run_scan`
/// must not shell out to a binary that happens to be installed on the machine (it is
/// installed on the development box, and the first run of this stage made every runner
/// test take ten seconds). Production enables it once at startup, which is the same seam
/// Go keeps as the package variable `nucleiAvailable`.
static NUCLEI_STAGE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Turn the post-crawl nuclei stage on for this process.
pub fn enable_nuclei_stage(enabled: bool) {
    NUCLEI_STAGE.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Is the post-crawl nuclei stage on?
pub fn nuclei_stage_enabled() -> bool {
    NUCLEI_STAGE.load(std::sync::atomic::Ordering::Relaxed)
}

pub mod anyhow_like {
    pub type Result<T> = std::result::Result<T, String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token_body() -> Vec<u8> {
        br#"const cfg = { github: "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" };"#.to_vec()
    }

    fn temp_store(tag: &str) -> (Store, std::path::PathBuf) {
        let path =
            std::env::temp_dir().join(format!("jsscan-runner-{tag}-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        (store, path)
    }

    fn route(url: &str, method: &str) -> jsscan_crawl::authdiff::Route {
        jsscan_crawl::authdiff::Route {
            host: url::Url::parse(url)
                .ok()
                .and_then(|parsed| parsed.host_str().map(str::to_string))
                .unwrap_or_default(),
            url: url.to_string(),
            method: method.to_string(),
            status_code: 200,
            unverified: false,
        }
    }

    #[test]
    fn a_body_with_a_token_writes_one_secret_row() {
        let (store, path) = temp_store("secret");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("scan1", &options).expect("create");

        let written = scan_and_store(&store, "scan1", "https://a.test/app.js", &token_body());
        assert_eq!(written, 1, "one credential is one row");

        let rows = jsscan_store::load_secrets(&store, "scan1").expect("load");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].source_url, "https://a.test/app.js");
        assert!(rows[0].value.starts_with("ghp_"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_publishable_key_is_gated_and_counted_not_stored() {
        let (store, path) = temp_store("publishable");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("scan-pub", &options).expect("create");

        let body = b"const k = 'pk_live_0123456789abcdefghijklmn';";
        let written = scan_and_store(&store, "scan-pub", "https://a.test/app.js", body);
        assert_eq!(written, 0, "a publishable key cannot authenticate");
        assert!(jsscan_store::load_secrets(&store, "scan-pub")
            .expect("load")
            .is_empty());
        assert!(
            store
                .warnings("scan-pub")
                .unwrap_or_default()
                .iter()
                .any(|warning| warning.contains("public-by-design")),
            "the suppression is counted in a warning"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_scan_of_two_pages_finds_the_one_credential() {
        let (store, path) = temp_store("scan");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 10,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };
        let seeds = vec!["https://a.test/app.js".to_string()];

        let report = run_scan(&store, "scan3", &options, &seeds, |url| {
            let body = if url.ends_with("app.js") {
                token_body()
            } else {
                b"<html>nothing here</html>".to_vec()
            };
            Ok(Fetched {
                status: 200,
                headers: jsscan_crawl::http1::Head {
                    status: 200,
                    headers: vec![("content-type".to_string(), "text/html".to_string())],
                },
                body,
                body_hash: "hash".to_string(),
            })
        })
        .expect("scan");

        assert!(report.pages >= 1);
        assert_eq!(report.secrets, 1, "exactly one credential across the pages");

        let rows = jsscan_store::load_secrets(&store, "scan3").expect("load");
        assert_eq!(rows.len(), 1);
        let scan = jsscan_store::read_scan::load_scan_row(&store, "scan3")
            .expect("row")
            .expect("some");
        assert_eq!(
            scan.status.to_lowercase(),
            "done",
            "done only after the writes flushed"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_embedded_source_is_scanned_and_attributed_to_the_original_file() {
        let (store, path) = temp_store("sourcemap");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 5,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };

        let report = run_scan(
            &store,
            "scan5",
            &options,
            &["https://a.test/app.js".to_string()],
            |url| {
                if url.ends_with(".map") {
                    let map = br#"{"version":3,"sources":["webpack://app/./src/api.ts"],
                        "sourcesContent":["export const t = \"ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\";"],
                        "names":[],"mappings":"AAAA"}"#;
                    return Ok(Fetched {
                        status: 200,
                        headers: jsscan_crawl::http1::Head {
                            status: 200,
                            headers: vec![(
                                "content-type".to_string(),
                                "application/json".to_string(),
                            )],
                        },
                        body: map.to_vec(),
                        body_hash: "map".to_string(),
                    });
                }
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![(
                            "content-type".to_string(),
                            "application/javascript".to_string(),
                        )],
                    },
                    body: b"var a = 1;\n//# sourceMappingURL=app.js.map\n".to_vec(),
                    body_hash: "js".to_string(),
                })
            },
        )
        .expect("scan");

        assert_eq!(report.secrets, 1, "the embedded original is scanned");
        let rows = jsscan_store::load_secrets(&store, "scan5").expect("load");
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].source_url, "https://a.test/src/api.ts",
            "the finding cites the original file, not the map"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_non_embedded_source_is_fetched_and_scanned() {
        let (store, path) = temp_store("fetch-src");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 5,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };

        let report = run_scan(
            &store,
            "scan6",
            &options,
            &["https://a.test/app.js".to_string()],
            |url| {
                let (body, content_type) = if url.ends_with(".map") {
                    (
                        br#"{"version":3,"sources":["webpack://app/./src/api.ts"],"mappings":"AAAA"}"#
                            .to_vec(),
                        "application/json",
                    )
                } else if url.ends_with("src/api.ts") {
                    (
                        br#"export const t = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";"#.to_vec(),
                        "application/typescript",
                    )
                } else {
                    (
                        b"var a = 1;\n//# sourceMappingURL=app.js.map\n".to_vec(),
                        "application/javascript",
                    )
                };
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), content_type.to_string())],
                    },
                    body,
                    body_hash: "h".to_string(),
                })
            },
        )
        .expect("scan");

        assert_eq!(report.secrets, 1, "the fetched original is scanned");
        let rows = jsscan_store::load_secrets(&store, "scan6").expect("load");
        assert_eq!(rows[0].source_url, "https://a.test/src/api.ts");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_cross_host_source_is_never_requested() {
        let (store, path) = temp_store("cross");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 5,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };
        let requested = std::sync::Mutex::new(Vec::new());

        let _ = run_scan(
            &store,
            "scan7",
            &options,
            &["https://a.test/app.js".to_string()],
            |url| {
                requested
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(url.to_string());
                let (body, content_type) = if url.ends_with(".map") {
                    (
                        br#"{"version":3,"sources":["https://other.test/x.ts"],"mappings":"AAAA"}"#
                            .to_vec(),
                        "application/json",
                    )
                } else {
                    (
                        b"var a = 1;\n//# sourceMappingURL=app.js.map\n".to_vec(),
                        "application/javascript",
                    )
                };
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), content_type.to_string())],
                    },
                    body,
                    body_hash: "h".to_string(),
                })
            },
        );

        assert!(
            !requested
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .any(|url| url.contains("other.test")),
            "a source on another host must never be requested: {requested:?}"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn robots_governs_source_map_fetches() {
        let (store, path) = temp_store("robots");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 10,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };
        let requested = std::sync::Mutex::new(Vec::new());

        let _ = run_scan(
            &store,
            "scan8",
            &options,
            &["https://a.test/app.js".to_string()],
            |url| {
                requested
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(url.to_string());
                let (body, content_type) = if url.ends_with("/robots.txt") {
                    (b"User-agent: *\nDisallow: /src/\n".to_vec(), "text/plain")
                } else if url.ends_with(".map") {
                    (
                        br#"{"version":3,"sources":["/src/a.ts","/public/b.ts"],"mappings":"AAAA"}"#
                            .to_vec(),
                        "application/json",
                    )
                } else if url.ends_with("/public/b.ts") {
                    (b"export const b = 1;".to_vec(), "application/typescript")
                } else {
                    (
                        b"var a = 1;\n//# sourceMappingURL=app.js.map\n".to_vec(),
                        "application/javascript",
                    )
                };
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), content_type.to_string())],
                    },
                    body,
                    body_hash: "h".to_string(),
                })
            },
        );

        assert!(
            !requested
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .any(|url| url.ends_with("/src/a.ts")),
            "a disallowed source must not be requested: {requested:?}"
        );
        assert!(
            requested
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .any(|url| url.ends_with("/public/b.ts")),
            "an allowed source must still be fetched: {requested:?}"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn each_host_gets_its_own_policy() {
        let (store, path) = temp_store("robots-multi");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 20,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };

        let requested = std::sync::Mutex::new(Vec::new());
        let _ = run_scan(
            &store,
            "scan9",
            &options,
            &[
                "https://a.test/app.js".to_string(),
                "https://b.test/app.js".to_string(),
            ],
            |url| {
                requested
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(url.to_string());
                let (body, content_type) = if url.starts_with("https://a.test/robots.txt") {
                    (b"User-agent: *\nDisallow: /src/\n".to_vec(), "text/plain")
                } else if url.starts_with("https://b.test/robots.txt") {
                    (b"User-agent: *\nAllow: /\n".to_vec(), "text/plain")
                } else if url.ends_with(".map") {
                    (
                        br#"{"version":3,"sources":["/src/a.ts"],"mappings":"AAAA"}"#.to_vec(),
                        "application/json",
                    )
                } else {
                    (
                        b"var a = 1;\n//# sourceMappingURL=app.js.map\n".to_vec(),
                        "application/javascript",
                    )
                };
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), content_type.to_string())],
                    },
                    body,
                    body_hash: "h".to_string(),
                })
            },
        );

        assert!(
            !requested
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .any(|url| url == "https://a.test/src/a.ts"),
            "a.test forbids /src/: {requested:?}"
        );
        assert!(
            requested
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .any(|url| url == "https://b.test/src/a.ts"),
            "b.test allows it, so its own policy must apply: {requested:?}"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_scan_that_fetched_nothing_ends_in_error() {
        let (store, path) = temp_store("unfetchable");
        let options = ScanOptions {
            domain: "unreachable.test".to_string(),
            max_requests: 5,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };

        let result = run_scan(
            &store,
            "scan4",
            &options,
            &["https://unreachable.test/".to_string()],
            |_url| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "no route to host",
                ))
            },
        );

        assert!(
            result.is_err(),
            "a scan with no pages is not a successful scan"
        );
        let scan = jsscan_store::read_scan::load_scan_row(&store, "scan4")
            .expect("row")
            .expect("some");
        assert_eq!(
            scan.status.to_lowercase(),
            "error",
            "the row must say why it failed"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn enumeration_seeds_the_crawl_with_discovered_names() {
        let (store, _path) = temp_store("enum");
        let options = ScanOptions {
            domain: "example.com".to_string(),
            max_requests: 30,
            enumerate: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };
        let requested = std::sync::Mutex::new(Vec::new());

        // A resolver that resolves nothing keeps this test about enumeration: with a real
        // lookup the seed list would depend on the machine's DNS, and every `.test` name
        // would come back dead.
        let report = run_scan_with_resolver(
            &store,
            "scanEnum",
            &options,
            &["https://example.com/".to_string()],
            &|_host: &str| Vec::new(),
            |url, _headers| {
                requested
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(url.to_string());
                let body = if url.contains("hackertarget") {
                    b"api.example.com,93.184.216.34\n".to_vec()
                } else if url.contains("cdx") {
                    br#"[["original"],["https://wayback.example.com/x"]]"#.to_vec()
                } else if url.contains("anubis") {
                    br#"["anubis.example.com"]"#.to_vec()
                } else if url.contains("urlscan") {
                    br#"{"results":[{"page":{"domain":"scan.example.com"}}]}"#.to_vec()
                } else if url.contains("/robots.txt") {
                    b"User-agent: *\nAllow: /\n".to_vec()
                } else {
                    b"<html>page</html>".to_vec()
                };
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), "text/html".to_string())],
                    },
                    body,
                    body_hash: "h".to_string(),
                })
            },
        )
        .expect("scan");

        for source in ["hackertarget", "cdx", "anubis", "urlscan"] {
            assert!(
                requested
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .iter()
                    .any(|url| url.contains(source)),
                "the {source} source must be asked for: {requested:?}"
            );
        }

        // The discovered names must have become seeds and been crawled, which is only
        // proved by the stored URL rows.
        let rows = jsscan_store::load_urls(&store, "scanEnum").expect("urls");
        let stored: Vec<String> = rows
            .iter()
            .map(|row| {
                serde_json::to_value(row).expect("json")["url"]
                    .as_str()
                    .unwrap_or("")
                    .to_string()
            })
            .collect();
        for host in [
            "api.example.com",
            "wayback.example.com",
            "anubis.example.com",
            "scan.example.com",
        ] {
            assert!(
                stored.iter().any(|url| url.contains(host)),
                "discovered {host} must be crawled: {stored:?}"
            );
        }
        assert!(report.pages >= 5, "four discovered hosts plus the seed");

        let names = jsscan_store::load_names(&store, "scanEnum").expect("names");
        let api = names
            .iter()
            .find(|name| name.name == "api.example.com")
            .expect("the enumerated name is stored");
        assert!(api.sources.contains(&"hackertarget".to_string()));
        assert!(names.iter().any(|name| name.name == "wayback.example.com"
            && name.sources.contains(&"wayback".to_string())));

        let shell = jsscan_store::read_scan::get_scan_shell_json(&store, "scanEnum")
            .expect("shell")
            .expect("row");
        assert_eq!(shell["enum"]["counts"]["unique"].as_u64(), Some(4));
        assert_eq!(shell["enum"]["counts"]["sole"].as_u64(), Some(4));
        assert_eq!(
            shell["enum"]["source_name_counts"]["hackertarget"].as_u64(),
            Some(1)
        );
        assert!(
            shell["crawl"]["counts"]["urls"].as_u64().unwrap_or(0) >= 4,
            "the crawl summary is written from stored URL rows"
        );
    }

    #[test]
    fn a_spec_found_by_the_scan_is_stored_as_evidence() {
        let (store, path) = temp_store("evidence");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 10,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };
        let spec = br#"{"openapi":"3.0.0","info":{"title":"API","version":"1"},
            "paths":{"/v1/items":{"get":{"summary":"List"}}}}"#;

        let report = run_scan(
            &store,
            "scanEv",
            &options,
            &["https://a.test/".to_string()],
            |url| {
                let body = if url.ends_with("/openapi.json") {
                    spec.to_vec()
                } else {
                    b"<html>app</html>".to_vec()
                };
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), "text/html".to_string())],
                    },
                    body,
                    body_hash: "h".to_string(),
                })
            },
        )
        .expect("scan");

        assert_eq!(report.evidence, 2, "one document row and one operation row");
        let rows = jsscan_store::load_evidence(&store, "scanEv").expect("evidence");
        assert_eq!(rows.len(), 2);
        let kinds: Vec<&str> = rows
            .iter()
            .map(|row| row["kind"].as_str().unwrap_or(""))
            .collect();
        assert!(kinds.contains(&"spec"));
        assert!(kinds.contains(&"path"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_credentialed_scan_records_an_auth_wall() {
        let (store, path) = temp_store("authdiff");
        let options: Options =
            serde_json::from_value(serde_json::json!({ "domain": "a.test" })).expect("options");
        store.create_scan("ad1", &options).expect("create");

        // The anonymous request is refused; the credentialed one is served.
        let mut request = |req: &jsscan_crawl::authdiff::ReplayRequest<'_>| {
            if req.headers.is_empty() {
                Some((403, "text/html".to_string(), b"forbidden".to_vec()))
            } else {
                Some((200, "application/json".to_string(), br#"{"id":1}"#.to_vec()))
            }
        };

        let written = replay_auth(
            &store,
            "ad1",
            &[route("https://a.test/api/x", "GET")],
            &[("authorization".to_string(), "Bearer t".to_string())],
            &[],
            &mut request,
        );
        assert_eq!(written, 1);

        let rows = jsscan_store::load_authdiff(&store, "ad1").expect("rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["verdict"], "auth_walls");
        assert_eq!(rows[0]["auth_status"], 200);
        assert_eq!(rows[0]["unauth_status"], 403);
        assert_eq!(rows[0]["second_id"], "unauthenticated");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn without_credentials_nothing_is_replayed() {
        let (store, path) = temp_store("no-creds");
        let called = std::cell::Cell::new(0);
        let mut request = |_: &jsscan_crawl::authdiff::ReplayRequest<'_>| {
            called.set(called.get() + 1);
            None
        };

        let written = replay_auth(
            &store,
            "ad2",
            &[route("https://a.test/api/x", "GET")],
            &[],
            &[],
            &mut request,
        );
        assert_eq!(written, 0);
        assert_eq!(called.get(), 0, "no identity means no requests at all");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_credentialed_scan_stores_an_auth_wall_from_its_own_crawl() {
        let (store, path) = temp_store("scan-authdiff");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 10,
            enumerate: false,
            auth_headers: vec![("authorization".to_string(), "Bearer t".to_string())],
            second_headers: Vec::new(),
            archived_bundles: false,
        };

        let report = run_scan(
            &store,
            "scanAD",
            &options,
            &["https://a.test/api/x".to_string()],
            |url| {
                let _ = url;
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), "text/html".to_string())],
                    },
                    body: b"<html>page</html>".to_vec(),
                    body_hash: "h".to_string(),
                })
            },
        )
        .expect("scan");

        // The anonymous crawl fetch never carries headers, so with this fake every replay
        // answers 200 for both identities: a potential BAC. The confirmation then mutates
        // the identifier and asks again — and the fake answers 200 for that too, which is
        // exactly the shape `confirmed_idor` describes (a *different* id still answered).
        assert_eq!(report.authdiff, 1, "one comparison, one row");
        let rows = jsscan_store::load_authdiff(&store, "scanAD").expect("rows");
        assert_eq!(rows[0]["verdict"], "confirmed_idor");
        assert_eq!(rows[0]["method"], "GET");
        assert_eq!(
            rows[0]["url"], "https://a.test/api/x",
            "the row cites the route, not the mutated probe"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_body_without_credentials_writes_nothing() {
        let (store, path) = temp_store("clean");
        let options: Options =
            serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("scan2", &options).expect("create");

        let written = scan_and_store(&store, "scan2", "https://a.test/", b"<html>hi</html>");
        assert_eq!(written, 0);
        assert!(jsscan_store::load_secrets(&store, "scan2")
            .expect("load")
            .is_empty());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_bundle_route_reaches_the_uri_table_as_an_unverified_candidate() {
        let (store, path) = temp_store("routes");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 5,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };
        let seeds = vec!["https://a.test/app.js".to_string()];

        let report = run_scan(&store, "scan-routes", &options, &seeds, |url| {
            let body = if url.ends_with("app.js") {
                br#"const orders = () => fetch("/api/v1/orders");"#.to_vec()
            } else {
                b"<html>nothing here</html>".to_vec()
            };
            Ok(Fetched {
                status: 200,
                headers: jsscan_crawl::http1::Head {
                    status: 200,
                    headers: vec![("content-type".to_string(), "text/html".to_string())],
                },
                body,
                body_hash: "hash".to_string(),
            })
        })
        .expect("scan");

        assert_eq!(report.routes, 1, "one route candidate from the bundle");
        let rows = jsscan_store::read_urls::load_urls(&store, "scan-routes").expect("urls");
        let route = rows
            .iter()
            .find(|row| row.url == "/api/v1/orders")
            .expect("route row");
        assert_eq!(route.kind, "route");
        assert!(route.unverified, "a bundle declares; the server confirms");
        assert_eq!(route.discovered_from, "https://a.test/app.js");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_bundle_body_key_reaches_the_parameters_table_bound_to_its_call() {
        let (store, path) = temp_store("params");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 5,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };
        let seeds = vec!["https://a.test/app.js".to_string()];

        let report = run_scan(&store, "scan-params", &options, &seeds, |url| {
            let body = if url.ends_with("app.js") {
                br#"fetch("/api/v1/orders?status=open", { method: "POST", body: JSON.stringify({ orderId: 1 }) });"#.to_vec()
            } else {
                b"<html>nothing here</html>".to_vec()
            };
            Ok(Fetched {
                status: 200,
                headers: jsscan_crawl::http1::Head {
                    status: 200,
                    headers: vec![("content-type".to_string(), "text/html".to_string())],
                },
                body,
                body_hash: "hash".to_string(),
            })
        })
        .expect("scan");

        assert_eq!(report.params, 2, "one query and one body parameter");
        let rows = jsscan_store::read_scan::load_params(&store, "scan-params").expect("params");
        let query = rows
            .iter()
            .find(|row| row.param_name == "status")
            .expect("query row");
        assert_eq!(query.param_type, "query");
        assert_eq!(query.http_method, "POST");
        let body = rows
            .iter()
            .find(|row| row.param_name == "orderId")
            .expect("body row");
        assert_eq!(body.param_type, "body_json");
        assert!(body.bound);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_passive_finding_reaches_the_findings_table_during_the_crawl() {
        let (store, path) = temp_store("signals");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 5,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };
        let seeds = vec!["https://a.test/".to_string()];

        let report = run_scan(&store, "scan-signals", &options, &seeds, |_url| {
            Ok(Fetched {
                status: 200,
                headers: jsscan_crawl::http1::Head {
                    status: 200,
                    headers: vec![
                        ("content-type".to_string(), "text/html".to_string()),
                        (
                            "set-cookie".to_string(),
                            "jsessionid=abc; Path=/".to_string(),
                        ),
                    ],
                },
                body: b"<html>hi</html>".to_vec(),
                body_hash: "hash".to_string(),
            })
        })
        .expect("scan");

        assert!(report.findings >= 2, "the weak cookie is two findings");
        let rows = jsscan_store::load_findings(&store, "scan-signals").expect("read");
        assert!(rows.iter().any(|row| row.kind == "cookie"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_config_probe_reaches_a_file_nothing_links_to() {
        let (store, path) = temp_store("probe");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 10,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };
        let seeds = vec!["https://a.test/".to_string()];

        let report = run_scan(&store, "scan-probe", &options, &seeds, |url| {
            let (status, body) = if url.ends_with("/.env") {
                (
                    200,
                    b"API_KEY=sk-live-abcdefghijklmnopqrstuvwxyz012345".to_vec(),
                )
            } else if url.ends_with('/') || url.ends_with("a.test") {
                (200, b"<html>hello</html>".to_vec())
            } else {
                (404, b"not found".to_vec())
            };
            Ok(Fetched {
                status,
                headers: jsscan_crawl::http1::Head {
                    status,
                    headers: vec![("content-type".to_string(), "text/html".to_string())],
                },
                body,
                body_hash: "hash".to_string(),
            })
        })
        .expect("scan");

        assert_eq!(
            report.probes,
            jsscan_crawl::config_probe::CONFIG_PROBE_PATHS.len(),
            "a plain host pays for the base list"
        );
        let rows = jsscan_store::read_urls::load_urls(&store, "scan-probe").expect("urls");
        assert!(rows.iter().any(|row| row.url == "https://a.test/.env"));
        assert!(report.secrets >= 1, "the served body is scanned");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_import_binds_to_the_exported_symbol_of_the_module_it_names() {
        let (store, path) = temp_store("modules");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 10,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };
        let seeds = vec![
            "https://a.test/src/auth.js".to_string(),
            "https://a.test/src/app.js".to_string(),
        ];

        let report = run_scan(&store, "scan-modules", &options, &seeds, |url| {
            let body: Vec<u8> = if url.ends_with("/auth.js") {
                b"export function login(user) { return user; }".to_vec()
            } else if url.ends_with("/app.js") {
                br#"import { login } from "./auth.js"; login({});"#.to_vec()
            } else {
                b"<html>nothing</html>".to_vec()
            };
            Ok(Fetched {
                status: 200,
                headers: jsscan_crawl::http1::Head {
                    status: 200,
                    headers: vec![("content-type".to_string(), "text/html".to_string())],
                },
                body,
                body_hash: "hash".to_string(),
            })
        })
        .expect("scan");

        assert_eq!(report.module_bindings, 1, "one exported symbol is imported");
        let rows = jsscan_store::load_module_exports(&store, "scan-modules").expect("rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["exported_symbol"], "login");
        assert_eq!(rows[0]["source_url"], "https://a.test/src/auth.js");
        assert_eq!(rows[0]["ref_url"], "https://a.test/src/app.js");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_source_map_hands_over_the_original_names_and_code() {
        let (store, path) = temp_store("sources");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 10,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };
        let seeds = vec!["https://a.test/app.js".to_string()];
        let map = br#"{
            "version": 3,
            "sources": ["../src/app.ts"],
            "sourcesContent": ["fetch(\"/api/orig\");"],
            "names": ["apiKey", "loadOrders"],
            "mappings": ""
        }"#;

        let report = run_scan(&store, "scan-sources", &options, &seeds, |url| {
            let (status, body): (u16, Vec<u8>) = if url.ends_with("app.js.map") {
                (200, map.to_vec())
            } else if url.ends_with("app.js") {
                (
                    200,
                    b"fetch(\"/x\");//# sourceMappingURL=app.js.map".to_vec(),
                )
            } else {
                (200, b"<html>nothing</html>".to_vec())
            };
            Ok(Fetched {
                status,
                headers: jsscan_crawl::http1::Head {
                    status,
                    headers: vec![("content-type".to_string(), "application/json".to_string())],
                },
                body,
                body_hash: "hash".to_string(),
            })
        })
        .expect("scan");

        assert_eq!(report.source_names, 2, "both names are persisted");

        let names = jsscan_store::load_source_names(&store, "scan-sources").expect("names");
        assert_eq!(names.len(), 2);
        assert!(names.iter().any(|row| row["name"] == "apiKey"));

        let rows = jsscan_store::read_urls::load_urls(&store, "scan-sources").expect("urls");
        let route = rows
            .iter()
            .find(|row| row.url == "/api/orig")
            .expect("the embedded original contributes a route");
        assert_eq!(
            route.discovered_from, "https://a.test/src/app.ts",
            "the finding cites the original file, not the map"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_lazy_chunk_is_followed_and_its_own_route_is_recorded() {
        let (store, path) = temp_store("chunks");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 10,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };
        let seeds = vec!["https://a.test/app.js".to_string()];

        let report = run_scan(&store, "scan-chunks", &options, &seeds, |url| {
            let body: Vec<u8> = if url.ends_with("app.js") {
                br#"import("/assets/lazy-1.js");"#.to_vec()
            } else if url.ends_with("lazy-1.js") {
                br#"fetch("/api/lazy");"#.to_vec()
            } else {
                b"<html>nothing</html>".to_vec()
            };
            Ok(Fetched {
                status: 200,
                headers: jsscan_crawl::http1::Head {
                    status: 200,
                    headers: vec![("content-type".to_string(), "text/javascript".to_string())],
                },
                body,
                body_hash: "hash".to_string(),
            })
        })
        .expect("scan");

        assert_eq!(report.chunks, 1, "the lazy chunk was fetched");
        let rows = jsscan_store::read_urls::load_urls(&store, "scan-chunks").expect("urls");
        assert!(rows
            .iter()
            .any(|row| row.url == "https://a.test/assets/lazy-1.js"));
        assert!(rows.iter().any(|row| row.url == "/api/lazy"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_inline_script_is_read_for_its_routes_and_parameters() {
        let (store, path) = temp_store("inline");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 5,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };
        let seeds = vec!["https://a.test/".to_string()];

        let report = run_scan(&store, "scan-inline", &options, &seeds, |_url| {
            Ok(Fetched {
                status: 200,
                headers: jsscan_crawl::http1::Head {
                    status: 200,
                    headers: vec![("content-type".to_string(), "text/html".to_string())],
                },
                body: br#"<html><script>fetch("/api/inline", { method: "POST", body: JSON.stringify({ id: 1 }) });</script></html>"#
                    .to_vec(),
                body_hash: "hash".to_string(),
            })
        })
        .expect("scan");

        assert!(report.routes >= 1, "the inline fetch is a route");
        assert!(
            report.params >= 1,
            "the inline body key is bound to its call"
        );
        let rows = jsscan_store::read_urls::load_urls(&store, "scan-inline").expect("urls");
        let route = rows
            .iter()
            .find(|row| row.url == "/api/inline")
            .expect("route row");
        assert_eq!(route.discovered_from, "https://a.test/");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_archive_pass_runs_only_when_the_scan_opts_in() {
        let (store, path) = temp_store("archive");
        let seeds = vec!["https://a.test/".to_string()];
        let listing = br#"[["timestamp","original","mimetype","digest"],["20240101000000","https://a.test/old.js","application/javascript","D1"]]"#;

        // Off: the CDX endpoint is never asked.
        let quiet = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 5,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
        };
        let report = run_scan(&store, "scan-quiet", &quiet, &seeds, |_url| {
            Ok(Fetched {
                status: 200,
                headers: jsscan_crawl::http1::Head {
                    status: 200,
                    headers: vec![("content-type".to_string(), "text/html".to_string())],
                },
                body: b"<html>hi</html>".to_vec(),
                body_hash: "h".to_string(),
            })
        })
        .expect("scan");
        assert_eq!(report.archived, 0);

        // On: the capture is fetched, stored and analysed.
        let opted_in = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 5,
            enumerate: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: true,
        };
        let report = run_scan(&store, "scan-archive", &opted_in, &seeds, |url| {
            let (status, body): (u16, Vec<u8>) = if url.contains("cdx") {
                (200, listing.to_vec())
            } else if url.contains("old.js") {
                (200, br#"fetch("/api/retired");"#.to_vec())
            } else {
                (200, b"<html>hi</html>".to_vec())
            };
            Ok(Fetched {
                status,
                headers: jsscan_crawl::http1::Head {
                    status,
                    headers: vec![("content-type".to_string(), "text/html".to_string())],
                },
                body,
                body_hash: "h".to_string(),
            })
        })
        .expect("scan");

        assert_eq!(report.archived, 1);
        let rows = jsscan_store::read_urls::load_urls(&store, "scan-archive").expect("urls");
        assert!(rows
            .iter()
            .any(|row| row.url == "https://a.test/old.js" && row.source == "wayback-archive"));
        assert!(rows.iter().any(|row| row.url == "/api/retired"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_form_login_cookie_reaches_the_crawl() {
        let (store, path) = temp_store("login");
        let options: Options = serde_json::from_value(json!({
            "domain": "a.test",
            "auth_config": {
                "form_login": {
                    "url": "https://a.test/login",
                    "username": "u",
                    "password": "p",
                    "username_field": "user",
                    "password_field": "pass"
                }
            }
        }))
        .expect("options");
        store.create_scan("scan-login", &options).expect("create");

        type SeenHeaders = Arc<std::sync::Mutex<Vec<Vec<(String, String)>>>>;
        let seen: SeenHeaders = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_fetch = Arc::clone(&seen);
        let report = run_scan_with_post(
            &store,
            "scan-login",
            &ScanOptions {
                domain: "a.test".to_string(),
                max_requests: 5,
                enumerate: false,
                auth_headers: Vec::new(),
                second_headers: Vec::new(),
                archived_bundles: false,
            },
            &["https://a.test/".to_string()],
            move |_url, headers| {
                seen_fetch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(headers.to_vec());
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), "text/html".to_string())],
                    },
                    body: b"<html>ok</html>".to_vec(),
                    body_hash: "h".to_string(),
                })
            },
            |method, url, _headers, body| {
                assert_eq!(method, "POST");
                assert_eq!(url, "https://a.test/login");
                let body = String::from_utf8_lossy(body);
                assert!(body.contains("user=u") && body.contains("pass=p"), "{body}");
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("Set-Cookie".to_string(), "session=s1; Path=/".to_string())],
                    },
                    body: Vec::new(),
                    body_hash: "h".to_string(),
                })
            },
        )
        .expect("scan");

        assert!(report.pages >= 1);
        let seen = seen.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(
            seen.iter().any(|headers| headers
                .iter()
                .any(|(name, value)| name == "Cookie" && value.contains("session=s1"))),
            "the login cookie must ride the crawl: {seen:?}"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn external_scripts_are_recorded_off_and_fetched_on() {
        let (store, path) = temp_store("external");
        let seeds = vec!["https://a.test/".to_string()];
        let page = br#"<html><script src="https://cdn.example/lib.js"></script></html>"#;

        let off: Options = serde_json::from_value(json!({ "domain": "a.test" })).expect("options");
        store.create_scan("scan-ext-off", &off).expect("create");
        let fetched_cdn = std::sync::atomic::AtomicBool::new(false);
        let report = run_scan(
            &store,
            "scan-ext-off",
            &ScanOptions {
                domain: "a.test".to_string(),
                max_requests: 5,
                enumerate: false,
                auth_headers: Vec::new(),
                second_headers: Vec::new(),
                archived_bundles: false,
            },
            &seeds,
            |url| {
                if url.contains("cdn.example") {
                    fetched_cdn.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), "text/html".to_string())],
                    },
                    body: page.to_vec(),
                    body_hash: "h".to_string(),
                })
            },
        )
        .expect("scan");
        assert_eq!(report.secrets, 0);
        assert!(
            !fetched_cdn.load(std::sync::atomic::Ordering::Relaxed),
            "off means the other origin is never asked"
        );
        let rows = jsscan_store::read_urls::load_urls(&store, "scan-ext-off").expect("urls");
        assert!(rows.iter().any(|row| {
            row.url == "https://cdn.example/lib.js"
                && row.source == "external-script"
                && row.status_code == 0
        }));

        let on: Options = serde_json::from_value(json!({
            "domain": "a.test",
            "fetch_external_scripts": true,
        }))
        .expect("options");
        store.create_scan("scan-ext-on", &on).expect("create");
        let report = run_scan(
            &store,
            "scan-ext-on",
            &ScanOptions {
                domain: "a.test".to_string(),
                max_requests: 5,
                enumerate: false,
                auth_headers: Vec::new(),
                second_headers: Vec::new(),
                archived_bundles: false,
            },
            &seeds,
            |url| {
                let (content_type, body) = if url.contains("cdn.example") {
                    ("application/javascript", token_body())
                } else {
                    ("text/html", page.to_vec())
                };
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), content_type.to_string())],
                    },
                    body,
                    body_hash: "h".to_string(),
                })
            },
        )
        .expect("scan");
        assert_eq!(report.secrets, 1, "the third-party bundle was scanned");
        let rows = jsscan_store::read_urls::load_urls(&store, "scan-ext-on").expect("urls");
        assert!(rows.iter().any(|row| {
            row.url == "https://cdn.example/lib.js"
                && row.source == "external-script"
                && row.status_code == 200
        }));

        let _ = std::fs::remove_file(&path);
    }
}
