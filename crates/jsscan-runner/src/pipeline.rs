//! The scan pipeline: crawl, post-crawl passes, and the terminal status.
//!
//! Split out of `lib.rs`; the pipeline is one function on purpose, and this file is
//! where its order of operations lives.

use super::auth_stage::prepare_auth;
use super::stages::{
    allowed_by_robots, host_crawl_boost, replay_auth, report_timing, rules_for, same_host,
    scan_and_store, seed_item_boost, store_candidate_url, store_url_as, timed_fetch,
    Sample,
};
use super::*;

// The pipeline's knobs are flat on purpose: a context struct would move the same list
// one indirection away and make each wrapper build it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_pipeline<F, P>(
    store: &Store,
    scan_id: &str,
    options: &ScanOptions,
    seeds: &[String],
    hub: Option<&hub::Hub>,
    resolve: &(dyn Fn(&str) -> Vec<String> + Send + Sync),
    cancel: Arc<AtomicBool>,
    fetch: F,
    post: P,
) -> anyhow_like::Result<ScanReport>
where
    F: Fn(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send + Sync,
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

    // A resume of a stop that happened after the crawl finished (nuclei or a
    // later pass) must not re-crawl: the frontier is empty by design and every
    // URL is already stored. The phase marker is consumed here so a later run of
    // the same scan crawls normally.
    let post_crawl_resume = jsscan_store::read_scan::load_scan_row(store, scan_id)
        .ok()
        .flatten()
        .map(|scan| matches!(scan.stopped_stage.as_str(), "nuclei" | "post-crawl"))
        .unwrap_or(false);
    if post_crawl_resume {
        let _ = store.set_stopped_stage(scan_id, "");
    }

    // Progress is persisted at most once a second and fanned out to any subscriber. The
    // first frame is emitted before the crawl so a dashboard that connected while the row
    // was queued paints movement immediately.
    let publisher = hub::Publisher::new(store, hub, scan_id);
    // The first frame must name the stage the scan is actually in. Saying
    // "crawling" before enumeration starts left the dashboard reporting
    // crawling while the scan row said `enumerating` — the two disagreed on
    // screen for the whole (slow) enumeration pass.
    if options.enumerate && !options.domain.is_empty() {
        publisher.emit(
            "enumerating",
            5,
            &format!("enumerating names for {} ({} seed host(s))", options.domain, seeds.len()),
        );
    } else {
        publisher.emit(
            "crawling",
            5,
            &format!("crawling {} in-scope host(s)", seeds.len()),
        );
    }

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

    // A post-crawl resume fetches nothing in this stage, so it asks no host for
    // robots either.
    if !post_crawl_resume {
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
        // Go's runner marks each stage on the scan row; the supervisor's blanket
        // "crawling" would otherwise sit there through enum and probe.
        if let Err(error) = store.set_status(scan_id, Status::Enumerating, "") {
            eprintln!("scan status not stored: {error}");
        }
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
        // Sources can still emit names outside the scanned domain; the parsers
        // filter their own tools, and anything that slips through is counted here
        // so the dashboard's excluded_out_of_domain stays accurate.
        let domain_lc = options.domain.to_ascii_lowercase();
        let domain_suffix = format!(".{domain_lc}");
        let mut excluded_out_of_domain: u64 = 0;
        if github_entry.is_some() {
            let signed = |url: &str, _headers: &[(String, String)]| lookup(url);
            if let Ok(names) = jsscan_enum::sources::github::collect(&options.domain, &signed) {
                for name in names {
                    if let Some(record) = jsscan_enum::normalize_subdomain(&name) {
                        let lname = record.name.to_ascii_lowercase();
                        if lname != domain_lc && !lname.ends_with(&domain_suffix) {
                            excluded_out_of_domain += 1;
                            continue;
                        }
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
                        let lname = record.name.to_ascii_lowercase();
                        if lname != domain_lc && !lname.ends_with(&domain_suffix) {
                            excluded_out_of_domain += 1;
                            continue;
                        }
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
        // DNS bruteforce (active enum): generate candidates from the built-in
        // wordlist and keep only the ones that resolve. Opt-in by source name,
        // like Go's registry; the guarded resolver keeps the lookups on the
        // same public-only path as every other name.
        let requested_sources: Vec<String> = scan_row
            .as_ref()
            .map(|scan| scan.options.sources.clone())
            .unwrap_or_default();
        for (source_name, permutations) in [
            ("dns-bruteforce", false),
            ("dns-bruteforce-perm", true),
        ] {
            if !requested_sources.iter().any(|s| s == source_name) {
                continue;
            }
            let resolve = |name: &str| {
                matches!(
                    jsscan_enum::resolve::Resolver::lookup_host(&GuardedResolver, name),
                    jsscan_enum::resolve::Lookup::Found(_)
                )
            };
            let names = jsscan_brute::collect(
                &options.domain,
                &jsscan_brute::default_wordlist(),
                &jsscan_brute::CollectOptions {
                    permutations,
                    ..Default::default()
                },
                &cancel,
                &resolve,
            );
            let count = names.len();
            for name in names {
                if let Some(record) = jsscan_enum::normalize_subdomain(&name) {
                    if record.wildcard_parent.is_none() {
                        name_sources
                            .entry(record.name.clone())
                            .or_default()
                            .insert(source_name.to_string());
                        *source_raw_counts.entry(source_name.to_string()).or_default() += 1;
                        seeds.push(format!("https://{}/", record.name));
                        discovered += 1;
                    }
                }
            }
            eprintln!("enumeration: {source_name} contributed {count} name(s)");
            // The dashboard shows this stage as `enumerating`; without a frame here
            // the live view sits silent for the whole pass (measured 186 s on
            // upstox, with a stale "crawling 1 in-scope host(s)" line the whole
            // time). Go's stage loop publishes as it goes, so this does too.
            publisher.emit(
                "enumerating",
                5,
                &format!(
                    "enumerating: {source_name} contributed {count} name(s) ({discovered} found so far)"
                ),
            );
        }
        // Streamed: each tool reports as it finishes, so the dashboard sees
        // enumeration moving instead of one silent multi-minute block. The
        // collected vector is the same shape the blocking call returned.
        let tool_results = crate::tools::run_selected_streaming(
            &options.domain,
            &external_tools,
            std::time::Duration::from_secs(120),
            |source, names| {
                publisher.emit(
                    "enumerating",
                    5,
                    &format!("enumerating: {source} contributed {} name(s)", names.len()),
                );
            },
        );
        for (source, names) in tool_results {
            let count = names.len();
            for name in names {
                if let Some(record) = jsscan_enum::normalize_subdomain(&name) {
                    let lname = record.name.to_ascii_lowercase();
                    if lname != domain_lc && !lname.ends_with(&domain_suffix) {
                        excluded_out_of_domain += 1;
                        continue;
                    }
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
        // Names a flood family produced stay seeds — the live stage still probes
        // them — but they are not stored. Go flags them LowConfidence in
        // Discover and skips them in persistEnum; this set is the same flag.
        let mut low_confidence: BTreeSet<String> = BTreeSet::new();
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
                append_warnings(store, scan_id, &[warning]);
                low_confidence = jsscan_enum::fabricate::low_confidence_names(&kept, &report);
            }
            filter_report = report;
        }

        if !name_sources.is_empty() {
            let mut skipped_low = 0usize;
            let mut rows: Vec<(String, Vec<String>)> = Vec::with_capacity(name_sources.len());
            for (name, sources) in &name_sources {
                if low_confidence.contains(name) {
                    skipped_low += 1;
                    continue;
                }
                rows.push((
                    name.clone(),
                    sources.iter().cloned().collect::<Vec<String>>(),
                ));
            }
            if skipped_low > 0 {
                let warning = format!(
                    "enum: skipped {skipped_low} low-confidence names (single-source, high drop-rate family)"
                );
                eprintln!("{warning}");
                append_warnings(store, scan_id, &[warning]);
            }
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
                    "excluded_out_of_domain": excluded_out_of_domain,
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

    // Enum-only scan (`live=false`): names are stored, nothing is probed or
    // crawled. Go ends the run here with a warning on the record so a terminal
    // row with zero hosts does not read as a complete scan (runner.go:483-489).
    if !options.live {
        let warning =
            "live check skipped — this scan enumerated names only; no host was probed and nothing was crawled";
        append_warnings(store, scan_id, &[warning.to_string()]);
        publisher.emit("done", 100, "enumeration complete (live check skipped)");
        // The supervisor writes `crawling` before the job and leaves the
        // terminal status to this function; without this the row stayed
        // "crawling" forever and could not even be deleted.
        if let Err(error) = store.set_status(scan_id, Status::Done, "") {
            eprintln!("scan status not stored: {error}");
        }
        publisher.done("");
        return Ok(ScanReport {
            scan_id: scan_id.to_string(),
            ..Default::default()
        });
    }

    // The liveness stage runs before the crawl and writes the host rows: the crawl should
    // visit names that answer, and a catch-all vhost must be excluded here rather than
    // crawled and reported as hundreds of live pages.
    publisher.emit(
        "probing",
        50,
        &format!("live-checking {} hosts", seeds.len()),
    );
    let mut live_probes: u64 = 0;
    // A resume that stopped during the crawl skips the probe: the seeds are the
    // stored alive hosts, and re-checking them is minutes of requests for rows
    // the store already has (Go's StageCrawling resume calls runCrawl directly).
    if !options.skip_live {
        if let Err(error) = store.set_status(scan_id, Status::Probing, "") {
            eprintln!("scan status not stored: {error}");
        }
    }
    let live = if options.skip_live {
        crate::live::LiveOutcome::default()
    } else {
        let mut probe = |url: &str| {
            live_probes += 1;
            fetch(url, &[])
        };
        let progress = |done: usize, total: usize| {
            let pct: i64 = 50 + (done * 45).checked_div(total).unwrap_or(0) as i64;
            publisher.emit("probing", pct, &format!("checked {done}/{total} hosts"));
        };
        // A probing resume keeps the rows the earlier pass already answered;
        // the stage merges them back so the save does not wipe them (Go's
        // resumeLive `kept`). Pending names are the only seeds.
        let kept_hosts: Vec<jsscan_core::model::HostRow> = if options.probe_resume {
            jsscan_store::load_hosts(store, scan_id)
                .unwrap_or_default()
                .into_iter()
                .filter(|host| !matches!(host.status.as_str(), "" | "not_checked"))
                .collect()
        } else {
            Vec::new()
        };
        crate::live::stage(
            store,
            scan_id,
            &options.domain,
            &seeds,
            resolve,
            &mut probe,
            &kept_hosts,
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
    if options.skip_live {
        publisher.emit(
            "probing",
            95,
            &format!("resuming crawl from {} stored alive host(s)", seeds.len()),
        );
    } else {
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
    }
    // Crawl seeds come from the stored host rows — the same set Go's
    // inScopeAliveSeeds reads — so a resume that skipped the probe still sees
    // every alive host, and restricted hosts seed too: deprioritised by the
    // queue boost, never dropped. JS-app hosts sort first so their robots and
    // pages enter the frontier ahead of the pack.
    let domain_lc = options.domain.to_ascii_lowercase();
    let domain_suffix = format!(".{domain_lc}");
    let mut crawl_seeds: Vec<(String, i32, bool)> = Vec::new();
    {
        let mut rows = jsscan_store::load_hosts(store, scan_id).unwrap_or_default();
        rows.sort_by(|a, b| {
            host_crawl_boost(&a.status, &a.tech_hints, a.content_length)
                .cmp(&host_crawl_boost(
                    &b.status,
                    &b.tech_hints,
                    b.content_length,
                ))
                .then_with(|| a.host.cmp(&b.host))
        });
        for host in rows {
            if !matches!(host.status.as_str(), "alive" | "alive_restricted") || host.out_of_scope {
                continue;
            }
            let name = host.host.to_ascii_lowercase();
            if name != domain_lc && !name.ends_with(&domain_suffix) {
                continue;
            }
            crawl_seeds.push((
                format!("https://{}/", host.host),
                host_crawl_boost(&host.status, &host.tech_hints, host.content_length),
                host.status == "alive_restricted",
            ));
        }
    }
    if crawl_seeds.is_empty() {
        // No stored rows — a crawl-only start on a scan that never probed, or a
        // live stage that found nothing. Fall back to the seeds as given.
        for seed in &seeds {
            crawl_seeds.push((seed.clone(), 0, false));
        }
    }

    let mut frontier = Frontier::new();
    // Bounded crawls cap the fetch share alive_restricted hosts may spend;
    // unlimited lifts it like every other budget (Go's opts.Unlimited gate).
    let mut policy = jsscan_crawl::engine::HostPolicy {
        restricted_cap_pct: if options.unlimited {
            0
        } else {
            jsscan_crawl::engine::RESTRICTED_CAP_PCT
        },
        ..Default::default()
    };
    // A post-crawl resume seeds nothing: the crawl is complete, and the passes
    // after it read the stored rows.
    if !post_crawl_resume {
        for (seed, boost, restricted) in &crawl_seeds {
            let item = seed_item_boost(seed, *boost)?;
            policy.boost.insert(item.host.to_ascii_lowercase(), *boost);
            if *restricted {
                policy.restricted.insert(item.host.to_ascii_lowercase());
            }
            frontier.push(item);
        }
    }
    // A resume continues the pending queue the stop captured, ahead of the seeds:
    // the seeds are re-entered anyway, and the frontier holds exactly the URLs the
    // stopped run discovered but never fetched. Restored items re-check scope and
    // dedupe through `Frontier::push`, so an out-of-scope or already-seeded URL is
    // dropped rather than fetched. A crawl-only re-run (no stored frontier) simply
    // iterates an empty list and seeds fresh.
    let stored_frontier = jsscan_store::read_scan::load_scan_row(store, scan_id)
        .ok()
        .flatten()
        .map(|scan| scan.status == "crawling" || !scan.stopped_stage.is_empty())
        .unwrap_or(false);
    if stored_frontier && !post_crawl_resume {
        if let Ok(items) = store.crawl_frontier(scan_id) {
            for mut item in items {
                let host = item.host.to_ascii_lowercase();
                if host != domain_lc && !host.ends_with(&domain_suffix) {
                    continue;
                }
                item.host = host;
                frontier.push(item);
            }
        }
    }

    let mut secrets = 0usize;
    let mut urls = 0usize;
    let mut route_rows = 0usize;
    let mut param_rows = 0usize;
    let mut finding_rows = 0usize;
    let mut probe_requests = 0usize;
    let mut source_names = 0usize;
    // Progress during the crawl, mirroring Go's runner_crawl.go emission points:
    // a frame per checked-URL milestone, per secrets batch and per route batch.
    // Without these the persisted progress_at froze at the probe's last frame
    // and the dashboard's "no progress" warning fired mid-crawl.
    let mut checked_urls = 0usize;
    let mut route_scripts = 0usize;
    // Source-map original identifiers, loaded once so a secret whose minified
    // variable name carries no signal can still be labelled — the same set
    // Go's EnrichSecretRowWithNames consults. Like Go, the set is fixed at
    // crawl start: names this crawl discovers are stored as they arrive and
    // label secrets on the next run.
    let source_names_set: std::collections::HashSet<String> =
        jsscan_store::load_source_names(store, scan_id)
            .unwrap_or_default()
            .iter()
            .filter_map(|row| {
                row.get("name")
                    .and_then(|name| name.as_str())
                    .map(str::to_string)
            })
            .collect();
    // Header findings are per host; the map is shared across the crawl.
    let mut signal_seen: std::collections::HashMap<String, ()> = std::collections::HashMap::new();
    // Body hashes already analysed this crawl: a byte-identical response taught
    // the scan nothing the first time, so it counts as an empty page for the
    // stall gate even though its rows are still refreshed.
    let mut seen_bodies: std::collections::HashSet<String> = std::collections::HashSet::new();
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
    let external_candidates: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    // JavaScript that names or answers like a GraphQL endpoint. The probe runs after
    // the crawl, and only when the scan opted into active confirmation.
    let graphql_urls: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
    // `JSSCAN_TIMING=1` prints where a real crawl spends its time. A standalone timing
    // harness measures a fetch in isolation; only the crawl knows about the pages that
    // are slow because of their size, their host, or their timeout.
    let timing = std::env::var("JSSCAN_TIMING").is_ok();
    let samples: std::sync::Mutex<Vec<Sample>> = std::sync::Mutex::new(Vec::new());
    let crawl_identity = Arc::clone(&identity);
    if let Err(error) = store.set_status(scan_id, Status::Crawling, "") {
        eprintln!("scan status not stored: {error}");
    }
    // Per-host pacing: one request per 100 ms to a host, lowered by a 429, a first
    // 403-after-200, or a recognised edge vendor. Politeness, not budget.
    let pacer = Arc::new(jsscan_crawl::pacing::Pacer::new(
        jsscan_crawl::pacing::DEFAULT_PER_HOST_DELAY,
    ));
    let blocked_hosts: std::sync::Mutex<Vec<jsscan_crawl::pacing::BlockedHost>> =
        std::sync::Mutex::new(Vec::new());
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
        options.workers,
        options.stall_pages,
        &policy,
        {
            // The identity is read per request: a token refresh may replace the bearer
            // mid-crawl, and the next page must carry the new one.
            let timed = timed_fetch(&fetch, timing, &samples);
            let identity = Arc::clone(&crawl_identity);
            let pacer = Arc::clone(&pacer);
            let blocked_hosts = &blocked_hosts;
            move |url: &str| {
                let host = jsscan_crawl::normalize::host_of(url);
                pacer.wait(&host);
                let headers = identity
                    .lock()
                    .map(|headers| headers.clone())
                    .unwrap_or_default();
                let result = timed(url, &headers);
                if let Ok(fetched) = &result {
                    let waf = !jsscan_signals::fingerprint_waf(
                        &jsscan_signals::Headers::from_pairs(fetched.headers.headers.clone()),
                        &host,
                    )
                    .is_empty();
                    let retry = jsscan_crawl::pacing::retry_after(fetched.header("retry-after"));
                    if let Some(blocked) =
                        pacer.note_response(&host, url, fetched.status, retry, waf)
                    {
                        if let Ok(mut list) = blocked_hosts.lock() {
                            list.push(blocked);
                        }
                    }
                }
                result
            }
        },
        |url, fetched, parent_depth| {
            let rules = rules_for(&rules_by_host, url);
            for candidate in jsscan_crawl::external::candidates(url, fetched) {
                if let Ok(mut candidates) = external_candidates.lock() {
                    candidates.push(candidate);
                }
            }
            // Real parent depth, not a flat 0: discover stamps children
            // parent+1, and the stall gate exempts depth ≤ 1 as root
            // exploration — a flat base made every child depth 1 and would
            // have exempted the whole crawl.
            let mut next = jsscan_crawl::discover(url, fetched, rules, parent_depth);
            // A script the browser loads outside the document — serviceWorker.register,
            // importScripts, new Worker — is crawled like any other script: the fetch
            // handler and the libraries are where an app's own API calls hide.
            let content_type = fetched.header("content-type").unwrap_or("");
            let javascript = url.ends_with(".js") || content_type.contains("javascript");
            let body = String::from_utf8_lossy(&fetched.body);
            if javascript {
                next.extend(jsscan_crawl::discover::worker_scripts(
                    url,
                    &body,
                    rules,
                    parent_depth,
                ));
            } else if content_type.contains("html") || content_type.is_empty() {
                // Inline <script> blocks register workers too; the page URL is
                // the base they resolve against, same as route extraction.
                for script in jsscan_crawl::html::extract_inline_scripts(&body)
                    .into_iter()
                    .take(50)
                {
                    next.extend(jsscan_crawl::discover::worker_scripts(
                        url,
                        &script,
                        rules,
                        parent_depth,
                    ));
                }
            }
            next
        },
        |url, fetched| {
            // Every page is scanned as it is fetched: the loop is the only holder of
            // the body, so this is the one place a finding can be made — and the only
            // place the response headers still exist, which is why the URL row is
            // written here rather than from the visits afterwards.
            let secrets_before = secrets;
            let routes_before = route_rows;
            let params_before = param_rows;
            root_fingerprints.observe(url, fetched);
            // Kind is decided before the row is written: the URI tab filters on
            // `lower(kind)`, and `url_scope.js_in_scope` counts `kind='js'`. Writing
            // every crawled response as "page" (the old behaviour) put scripts in
            // the page bucket, so the JS filter matched nothing and the scan
            // reported zero JS in scope while it was parsing hundreds of bundles.
            let javascript = url.ends_with(".js")
                || fetched
                    .header("content-type")
                    .unwrap_or("")
                    .contains("javascript");
            let kind = if javascript { "js" } else { "page" };
            urls += store_url_as(store, scan_id, url, fetched, "crawl", kind);
            if jsscan_crawl::wasm::is_wasm_body(&fetched.body) {
                let wasm = wasm_stage::scan(store, scan_id, url, &fetched.body, &source_names_set);
                secrets += wasm.secrets;
                route_rows += wasm.routes;
            } else {
                secrets += scan_and_store(store, scan_id, url, &fetched.body, &source_names_set);
            }
            // Go emits one frame per secrets batch (runner_crawl.go handleSecrets);
            // the publisher's 1/s throttle bounds the write rate.
            if secrets != secrets_before {
                publisher.emit(
                    "crawling",
                    5,
                    &format!(
                        "secrets: {} new from {} (total: {})",
                        secrets - secrets_before,
                        url,
                        secrets
                    ),
                );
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
            // The stall gate's "produced something new" answer. Go tallies the new
            // items each visit emitted (routed by sourceURL, so a re-analysed
            // bundle does not count twice) and resets the streak when that is
            // non-zero. The port must match that: a visit that added secrets,
            // routes or parameters is progress, full stop.
            //
            // This used to be `seen_bodies.insert(...) && (deltas)`, which is
            // inverted: `insert` returns true for a body seen for the FIRST time,
            // so it demanded `first time AND new rows`. A novel page therefore
            // answered false and counted as an empty page — the exact opposite of
            // what the comment claimed. On upstox that stopped a crawl at 20 pages
            // with 306 scripts still queued.
            let first_time = seen_bodies.insert(fetched.body_hash.clone());
            let produced =
                secrets != secrets_before || route_rows != routes_before || param_rows != params_before;
            // Go's OnRoutes frame (runner_crawl.go): one milestone emit per script
            // that yielded candidates, bounded by the publisher's 1/s throttle.
            let route_delta = route_rows - routes_before;
            if route_delta > 0 {
                route_scripts += 1;
                if route_scripts.is_multiple_of(5) || route_rows == route_delta || route_rows % 25 < route_delta
                {
                    publisher.emit(
                        "crawling",
                        5,
                        &format!(
                            "JS route candidates: {} from {} scripts with matches (latest: {})",
                            route_rows, route_scripts, url
                        ),
                    );
                }
            }
            // Go's Progress callback: `checked N URLs` on the first completion and
            // every fifth, so a live crawl keeps progress_at moving.
            checked_urls += 1;
            if checked_urls == 1 || checked_urls.is_multiple_of(5) {
                publisher.emit("crawling", 5, &format!("checked {} URLs", checked_urls));
            }
            // A byte-identical body contributes rows only if it genuinely added
            // something (Go's stallSeen rule keeps it from counting twice); either
            // way the answer is "did this visit produce anything new".
            let _ = first_time;
            produced
        },
    );
    // A stop captures the pending queue; a resume restores it. Without this the
    // backtrack resume discarded every discovered-but-unfetched URL and restarted
    // from the host seeds — the difference between continuing a crawl and running
    // it again. A clean finish clears it so a stale frontier is never replayed.
    if cancel.load(std::sync::atomic::Ordering::Relaxed) {
        if let Err(error) = store.set_crawl_frontier(scan_id, &outcome.captured) {
            eprintln!("crawl frontier not stored: {error}");
        }
    } else {
        let _ = store.set_crawl_frontier(scan_id, &[]);
    }

    // A host that answered 200 and then started refusing is the shape of a WAF
    // engaging. The pacer recorded the first such block per host; store it as a
    // finding, not only a penalty the operator never sees.
    let blocked = blocked_hosts
        .lock()
        .map(|list| list.clone())
        .unwrap_or_default();
    if !blocked.is_empty() {
        finding_rows += crate::signals_stage::store_blocked_hosts(store, scan_id, &blocked);
    }

    // The stall gate tripped: name it where an operator reads the scan, not just
    // in the server log. The warning joins the same persisted list every other
    // stage warning uses; the stopped message below quotes it when the stop is
    // honoured at this boundary.
    let stall_warning = outcome.stalled.then(|| {
        format!(
            "crawl: stopped after {} consecutive pages with no new findings (stall_pages={})",
            options.stall_pages, options.stall_pages
        )
    });
    if let Some(warning) = &stall_warning {
        eprintln!("{warning}");
        append_warnings(store, scan_id, std::slice::from_ref(warning));
    }

    if timing {
        if let Ok(samples) = samples.lock() {
            report_timing(&samples);
        }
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
                secrets += scan_and_store(
                    store,
                    scan_id,
                    &original,
                    content.as_bytes(),
                    &source_names_set,
                );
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
                secrets +=
                    scan_and_store(store, scan_id, &reachable, &source.body, &source_names_set);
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
        // it. GET rides the crawl fetch; write methods ride the same POST transport the
        // form login uses, so a replayed POST is a request actually sent — never a body
        // invented for a method that was not issued.
        let post_arc = Arc::clone(&post);
        let mut requester =
            |request: &jsscan_crawl::authdiff::ReplayRequest<'_>| -> jsscan_crawl::authdiff::Response {
                let page = if request.method.eq_ignore_ascii_case("GET") {
                    fetch(request.url, request.headers)
                } else {
                    let mut headers: Vec<(String, String)> = request.headers.to_vec();
                    if !request.content_type.is_empty()
                        && !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                    {
                        headers.push((
                            "Content-Type".to_string(),
                            request.content_type.to_string(),
                        ));
                    }
                    post_arc(request.method, request.url, &headers, request.body)
                };
                match page {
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
        // A stall stop says so in the status message itself; a stop the operator
        // asked for keeps its plain wording, byte for byte.
        let stopped_message = match &stall_warning {
            Some(warning) => format!("stopped — partial crawl kept ({warning})"),
            None => "stopped — partial crawl kept".to_string(),
        };
        if let Err(error) =
            store.set_status(scan_id, Status::Stopped, &stopped_message)
        {
            eprintln!("scan status not stored: {error}");
        }
        publisher.stopped(&stopped_message);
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
        let fetched_chunks =
            chunk_stage::run(store, scan_id, &chunk_urls, &source_names_set, |url| {
                fetch(url, &[])
            });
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
        let run = archive_stage::run(store, scan_id, &options.domain, &source_names_set, &mut get);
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
        let probed = config_stage::run(
            store,
            scan_id,
            &probe_hosts,
            &root_fingerprints,
            &source_names_set,
            |url| fetch(url, &[]),
        );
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
                append_warnings(store, scan_id, &report.warnings);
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
    let external_seen = external_candidates
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    let external_targets = jsscan_crawl::external::select(
        &external_seen,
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
            secrets += scan_and_store(store, scan_id, url, &page.body, &source_names_set);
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
        // The pass can run for the whole stage timeout and publishes nothing
        // itself, so the dashboard used to keep showing the last crawl frame.
        publisher.emit("nuclei", 5, "nuclei: scanning stored targets");
        let rows = with_heartbeat(
            &publisher,
            "nuclei",
            std::time::Duration::from_secs(15),
            || nuclei::run_nuclei_pass(store, scan_id, Arc::clone(&cancel)),
        );
        publisher.emit("nuclei", 95, &format!("nuclei: {rows} finding(s)"));
        rows
    } else {
        0
    };

    // A stop during the post-crawl passes: the nuclei pass returned (its
    // watchdog kills the group on cancel), the data is stored, and the scan
    // ends stopped with a marker the resume understands instead of crawling again.
    if cancel.load(std::sync::atomic::Ordering::Relaxed) {
        if let Err(error) = jsscan_store::save_crawl_summary(store, scan_id, "mild") {
            eprintln!("crawl summary not stored: {error}");
        }
        let _ = store.set_stopped_stage(scan_id, "post-crawl");
        let message = "stopped — post-crawl passes kept their data";
        if let Err(error) = store.set_status(scan_id, Status::Stopped, message) {
            eprintln!("scan status not stored: {error}");
        }
        publisher.stopped(message);
        return Ok(ScanReport {
            scan_id: scan_id.to_string(),
            ..Default::default()
        });
    }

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

    // The opt-in realtime handshake probe: one upgrade per ws-discovery row,
    // no frames. The switch is read back from the scan row, so a toggle flipped
    // mid-scan wins. A failure is logged, never fatal.
    let ws_probed = crate::ws_stage::probe_if_requested(store, scan_id);
    if ws_probed > 0 {
        publisher.emit(
            "crawling",
            5,
            &format!("probed {ws_probed} websocket endpoint(s)"),
        );
    }

    // Route confirmation: ask the server which mined JS routes exist. Runs in
    // every mode (Go's rule), bounded by the stage's own caps, GET/HEAD/OPTIONS
    // only. A failure here is logged, never fatal: the candidates are stored
    // either way and stay unverified. Placed after the flush and before the
    // terminal status so the dashboard paints verified routes in one frame;
    // auth-diff and nuclei read them on the next run (and, for nuclei, this
    // run's already-stored verified pages).
    match crate::route_verify::verify_routes_live(store, scan_id, options.unlimited) {
        Ok(route_report) => {
            report.routes_verified = route_report.verified;
            if route_report.checked > 0 {
                let warning = format!(
                    "route verification: {} confirmed, {} rejected, {} inconclusive ({} skipped)",
                    route_report.verified,
                    route_report.rejected,
                    route_report.inconclusive,
                    route_report.skipped
                );
                eprintln!("{warning}");
                append_warnings(store, scan_id, &[warning]);
            }
        }
        Err(error) => eprintln!("route verification {scan_id}: {error}"),
    }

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

    // Opt-in evidence collection, same placement: after the crawl's writes,
    // before the terminal status. Passive sources only (OpenAPI GETs on the
    // target, targeted Wayback), bounded to 25 hosts, and the run is
    // recorded even when nothing responded — the Evidence tab then shows
    // "collected: 0" instead of asking for a manual click forever.
    if options.collect_evidence {
        match crate::evidence_stage::collect_evidence_live(store, scan_id, &options.domain) {
            Ok(evidence) => {
                let warning = format!(
                    "evidence: collected {} row(s) from {} host(s) (openapi + wayback)",
                    evidence.collected, evidence.hosts
                );
                eprintln!("{warning}");
                append_warnings(store, scan_id, &[warning]);
            }
            Err(error) => eprintln!("collect evidence {scan_id}: {error}"),
        }
    }

    // The last boundary: a stop requested during verification or evidence must
    // not be overwritten by a Done status.
    if cancel.load(std::sync::atomic::Ordering::Relaxed) {
        let _ = store.set_stopped_stage(scan_id, "post-crawl");
        let message = "stopped — post-crawl passes kept their data";
        if let Err(error) = store.set_status(scan_id, Status::Stopped, message) {
            eprintln!("scan status not stored: {error}");
        }
        publisher.stopped(message);
        return Ok(report);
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

/// Run `work` while emitting a heartbeat frame every `interval`.
///
/// A subprocess stage (nuclei) can be silent for minutes; without this the
/// dashboard keeps showing the previous stage's message and looks frozen. The
/// frame says the stage is still running, not that it found anything.
fn with_heartbeat<T>(
    publisher: &crate::hub::Publisher<'_>,
    stage: &str,
    interval: std::time::Duration,
    work: impl FnOnce() -> T,
) -> T {
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let stop_ref = &stop;
        let step = std::time::Duration::from_millis(50).min(interval);
        scope.spawn(move || {
            let mut waited = std::time::Duration::ZERO;
            while !stop_ref.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(step);
                waited += step;
                if waited >= interval {
                    waited = std::time::Duration::ZERO;
                    publisher.emit(stage, 5, &format!("{stage}: running"));
                }
            }
        });
        let out = work();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_with_scan(tag: &str) -> (Store, String) {
        let path = std::env::temp_dir().join(format!(
            "jsscan-pipeline-warnings-{tag}-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).expect("open");
        let id = format!("scan-{tag}");
        let options: jsscan_core::model::Options =
            serde_json::from_value(serde_json::json!({ "domain": "a.test" })).expect("options");
        store.create_scan(&id, &options).expect("create");
        (store, id)
    }

    #[test]
    fn appending_warnings_keeps_what_an_earlier_stage_already_stored() {
        let (store, id) = store_with_scan("append");
        store
            .set_warnings(&id, Some(&["enum: first".to_string()]))
            .expect("seed");

        append_warnings(&store, &id, &["crawl: second".to_string()]);

        assert_eq!(
            store.warnings(&id).expect("read"),
            vec!["enum: first".to_string(), "crawl: second".to_string()],
            "a later stage must extend the list, never replace it"
        );
    }

    #[test]
    fn appending_the_same_warning_twice_stores_it_once() {
        let (store, id) = store_with_scan("dedupe");

        append_warnings(&store, &id, &["crawl: stall".to_string()]);
        append_warnings(&store, &id, &["crawl: stall".to_string()]);

        assert_eq!(
            store.warnings(&id).expect("read"),
            vec!["crawl: stall".to_string()],
            "a resume that re-stalls at the same gate must not grow the list"
        );
    }

    #[test]
    fn appending_several_warnings_adds_the_new_ones_in_order() {
        let (store, id) = store_with_scan("batch");
        store
            .set_warnings(&id, Some(&["first".to_string(), "second".to_string()]))
            .expect("seed");

        append_warnings(
            &store,
            &id,
            &["second".to_string(), "third".to_string(), "fourth".to_string()],
        );

        assert_eq!(
            store.warnings(&id).expect("read"),
            vec![
                "first".to_string(),
                "second".to_string(),
                "third".to_string(),
                "fourth".to_string()
            ],
            "existing order is kept and only genuinely new entries are added"
        );
    }

    #[test]
    fn a_silent_stage_emits_heartbeat_frames() {
        let (store, id) = store_with_scan("heartbeat");
        let hub = crate::hub::Hub::new();
        let (receiver, _subscription) = hub.subscribe(&id);
        let publisher = crate::hub::Publisher::new(&store, Some(&hub), &id);

        let out = with_heartbeat(
            &publisher,
            "nuclei",
            std::time::Duration::from_millis(20),
            || {
                std::thread::sleep(std::time::Duration::from_millis(90));
                7
            },
        );

        assert_eq!(out, 7, "the work's answer is returned unchanged");
        let frames: Vec<_> = receiver.try_iter().collect();
        assert!(frames.len() >= 2, "{} heartbeat frame(s)", frames.len());
        assert!(frames.iter().all(|frame| frame.stage == "nuclei"));
    }
}
