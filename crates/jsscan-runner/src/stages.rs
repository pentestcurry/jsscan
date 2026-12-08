//! The crawl's persistence and replay helpers, split out of `lib.rs`.

use super::*;

/// One fetch, as the timing report sees it.
#[derive(Debug, Clone)]
pub(crate) struct Sample {
    pub url: String,
    pub duration: std::time::Duration,
    pub size: usize,
    pub ok: bool,
    /// True when this request reused a pooled connection. A slow *reuse* means the
    /// pool is churning; a slow *open* is just a cold connection.
    pub reused: bool,
}

/// Wrap a fetch so each call's duration and size are recorded when timing is on.
/// The wrapper is `Fn`/`Sync` because the crawl's worker pool shares it.
pub(crate) fn timed_fetch<'a, F>(
    fetch: &'a F,
    timing: bool,
    samples: &'a std::sync::Mutex<Vec<Sample>>,
) -> impl Fn(&str, &[(String, String)]) -> std::io::Result<Fetched> + Sync + 'a
where
    F: Fn(&str, &[(String, String)]) -> std::io::Result<Fetched> + Sync,
{
    move |url: &str, headers: &[(String, String)]| {
        let start = std::time::Instant::now();
        let result = fetch(url, headers);
        if timing {
            let elapsed = start.elapsed();
            if let Ok(mut samples) = samples.lock() {
                samples.push(Sample {
                    url: url.to_string(),
                    duration: elapsed,
                    size: result.as_ref().map(|page| page.body.len()).unwrap_or(0),
                    ok: result.is_ok(),
                    reused: jsscan_crawl::session::last_was_reuse(),
                });
            }
        }
        result
    }
}

/// Print the distribution: mean, p50, p95, and the slowest five.
pub(crate) fn report_timing(samples: &[Sample]) {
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

/// The policy for a URL's host, or an empty one.
pub(crate) fn rules_for<'a>(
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
pub(crate) fn allowed_by_robots(url: &str, rules: &[jsscan_crawl::robots::Rule]) -> bool {
    match url::Url::parse(url) {
        Ok(parsed) => jsscan_crawl::robots::allowed(parsed.path(), rules),
        // An unparseable URL is never requested, so the answer is immaterial.
        Err(_) => false,
    }
}

/// Do two URLs share a host?
pub(crate) fn same_host(left: &str, right: &str) -> bool {
    match (url::Url::parse(left), url::Url::parse(right)) {
        (Ok(left), Ok(right)) => left.host_str() == right.host_str(),
        _ => false,
    }
}

/// The live probe's framework fingerprints: a host serving one of these stacks
/// is where the JavaScript worth crawling lives. Mirrors Go's `jsAppTechHints`.
const JS_APP_TECH_HINTS: [&str; 6] = ["react", "vue", "angular", "nextjs", "nodejs", "webpack"];

/// The crawl queue bias one probed host earns — Go's `hostCrawlBoost`. A host
/// that fingerprinted as a JS app goes ahead of equal-URL-type peers; a host
/// that answers every path with 401/403 goes last. It is still crawled (and
/// still recorded); it just stops competing for the same budget as open app
/// hosts.
/// Probe body size at which an alive host counts as having served a real
/// document — Go's `contentRichBodyBytes`.
pub(crate) const CONTENT_RICH_BODY_BYTES: i64 = 512;

pub(crate) fn host_crawl_boost(status: &str, hints: &[String], content_length: i64) -> i32 {
    let mut boost = 0;
    if status == "alive_restricted" {
        boost += 15;
    }
    if hints
        .iter()
        .any(|hint| JS_APP_TECH_HINTS.contains(&hint.to_ascii_lowercase().as_str()))
    {
        boost -= 10;
    }
    if status == "alive" {
        if content_length >= CONTENT_RICH_BODY_BYTES {
            boost -= 5;
        } else if content_length == 0 {
            boost += 5;
        }
    }
    boost
}

/// A seed whose every URL inherits the live stage's per-host queue bias.
pub(crate) fn seed_item_boost(seed: &str, boost: i32) -> anyhow_like::Result<FrontierItem> {
    let url = url::Url::parse(seed).map_err(|error| error.to_string())?;
    Ok(FrontierItem {
        url: url.to_string(),
        host: url.host_str().unwrap_or_default().to_string(),
        scheme: url.scheme().to_string(),
        source: "seed".to_string(),
        depth: 0,
        priority: 20u32.saturating_add_signed(boost),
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
pub(crate) fn store_candidate_url(store: &Store, scan_id: &str, url: &str) -> usize {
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
///
/// `names` is the scan's source-map original identifiers, loaded once per crawl:
/// a secret whose minified variable name carries no signal is labelled with the
/// nearest original name in its context window — the same enrichment Go's
/// `EnrichSecretRowWithNames` applies. Values are never touched.
pub fn scan_and_store(
    store: &Store,
    scan_id: &str,
    url: &str,
    body: &[u8],
    names: &std::collections::HashSet<String>,
) -> usize {
    let hits = if is_js_url(url) {
        jsscan_crawl::scan::scan_js_body(url, body)
    } else {
        jsscan_crawl::scan::scan_body(url, body)
    };
    let hits = apply_source_names(hits, names);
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
        // Policy classification at ingest (Tier 0 → checksum → Tier A → Tier B),
        // mirroring Go's `policy.Classify`. Tier 0 only ever touches the unnamed
        // `high_entropy_string` family, so typed findings keep their status;
        // junk hashes/non­ces land as DEMOTED_PUBLIC and the rollup/UI filter
        // them out of the live view instead of storing them as UNCLASSIFIED.
        let verdict = jsscan_policy::classify(
            &jsscan_policy::Finding {
                r#type: hit.type_name.to_string(),
                value: hit.value.clone(),
                context: hit.context.clone(),
                source_url: url.to_string(),
                peers: Vec::new(),
            },
            &jsscan_policy::Meta {
                gh_checksum: jsscan_policy::gh_checksum_status(&hit.value).to_string(),
                ..Default::default()
            },
        );
        // Ingest enrichment (Go's `EnrichSecretRow`): the syntactic role of the
        // literal is a fact the byte-window classifier can state, and it is what
        // the triage policy reads. A source-map original name, when one is
        // available, is the stronger symbol path and wins over the property path.
        let site = jsscan_astsink::analyze_window(&hit.context, &hit.value);
        let source_label = source_name_label(&hit.context, &hit.value, names);
        let symbol_path = if source_label.is_empty() {
            site.prop_path.clone()
        } else {
            source_label
        };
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
            "policy_status": verdict.status,
            "ast_sink_type": site.sink,
            "enclosing_symbol_path": symbol_path,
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
        append_warnings(store, scan_id, &[warning]);
    }
    written
}

/// Apply the source-map originals as labels to the hits the AST pass left
/// unnamed. The label is the nearest original identifier in the context window
/// (the same evidence [`source_name_label`] records), so a hit the map names a
/// credential can be promoted, and a keyword claim the map contradicts demoted.
fn apply_source_names(
    mut hits: Vec<jsscan_secrets::Hit>,
    names: &std::collections::HashSet<String>,
) -> Vec<jsscan_secrets::Hit> {
    if names.is_empty() {
        return hits;
    }
    for hit in &mut hits {
        if hit.type_name != jsscan_secrets::HIGH_ENTROPY_TYPE
            && hit.type_name != "credential_context_string"
        {
            continue;
        }
        let label = source_name_label(&hit.context, &hit.value, names);
        if label.is_empty() {
            continue;
        }
        if hit.type_name == jsscan_secrets::HIGH_ENTROPY_TYPE {
            if jsscan_secrets::context_label(&label, &hit.value) {
                hit.type_name = jsscan_secrets::LABELLED_CREDENTIAL_TYPE;
                hit.severity = "medium".to_string();
                hit.description =
                    "Credential-named value (a source-map original says so)".to_string();
                hit.label = label;
            }
        } else if !jsscan_secrets::context_label(&label, &hit.value) {
            hit.type_name = jsscan_secrets::HIGH_ENTROPY_TYPE;
            hit.severity = "low".to_string();
            hit.description =
                "Unnamed high-entropy string (the source names it something else)".to_string();
            hit.label = label;
        }
    }
    hits
}

/// Whether the URL names a JavaScript document, where AST binding names exist.
fn is_js_url(url: &str) -> bool {
    url::Url::parse(url)
        .map(|parsed| {
            let path = parsed.path();
            path.ends_with(".js") || path.ends_with(".mjs")
        })
        .unwrap_or(false)
}

/// Identifier-shaped tokens in a context window, as source-map `names[]`
/// entries are original identifiers: only tokens that appear verbatim can
/// match — a fully minified token never does, and that is the honest limit of
/// this label. Ported from `sourceIdentRe`/`SourceNameLabel` in
/// `internal/platform/ingest_enrich.go`.
fn source_ident_re() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| regex::Regex::new(r"[A-Za-z_$][A-Za-z0-9_$]*").expect("source ident regex"))
}

/// The source-map name nearest the secret value in the context window, or ""
/// when no name appears. The nearest match wins so a window naming several
/// identifiers labels the binding, not a neighbour.
pub(crate) fn source_name_label(
    context: &str,
    value: &str,
    names: &std::collections::HashSet<String>,
) -> String {
    if names.is_empty() || context.is_empty() {
        return String::new();
    }
    let value_at = context.find(value);
    let mut best = String::new();
    let mut best_dist: Option<isize> = None;
    for captures in source_ident_re().captures_iter(context) {
        let whole = captures.get(0).expect("whole match");
        let name = whole.as_str();
        if !names.contains(name) {
            continue;
        }
        // Go's distance is signed: a match overlapping the value's start counts
        // negative and wins over every separated candidate.
        let dist = match value_at {
            Some(at) if whole.end() <= at => (at - whole.end()) as isize,
            Some(at) => whole.start() as isize - at as isize,
            None => whole.start() as isize,
        };
        if best_dist.is_none_or(|current| dist < current) {
            best = name.to_string();
            best_dist = Some(dist);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::host_crawl_boost;
    use jsscan_core::testtemp::TestDir;
    use serde_json::json;

    #[test]
    fn boost_prefers_js_apps_and_postpones_restricted_hosts() {
        assert_eq!(
            host_crawl_boost("alive", &["nginx".into(), "react".into()], 4096),
            -15
        );
        assert_eq!(host_crawl_boost("alive_restricted", &[], 200), 15);
        assert_eq!(
            host_crawl_boost("alive_restricted", &["nextjs".into()], 200),
            5
        );
        assert_eq!(host_crawl_boost("alive", &["nginx".into()], 4096), -5);
        assert_eq!(host_crawl_boost("alive", &["nginx".into()], 0), 5);
        assert_eq!(host_crawl_boost("alive", &["nginx".into()], 100), 0);
    }

    fn store_with_scan(dir: &TestDir) -> jsscan_store::Store {
        let store = jsscan_store::Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");
        store
    }

    #[test]
    fn a_tier0_constant_is_stored_demoted_not_unclassified() {
        // Tier-0 noise (here a nanoid alphabet table — the repeated-substring
        // alphabet rule) must land as DEMOTED_PUBLIC at ingest so the
        // rollup/UI can filter it, instead of sitting at the UNCLASSIFIED
        // default like every other row. Values are stored verbatim either way.
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let names = std::collections::HashSet::new();
        let body = br#"const t = "useandom-26T198340PX75pxJACKVERYMINDBUSHMINDBUSHMINDBUSH";"#;
        let written = super::scan_and_store(
            &store,
            "s1",
            "https://a.test/app.js",
            body,
            &names,
        );
        assert!(written >= 1, "the constant was detected and stored");

        let rows = jsscan_store::load_secrets(&store, "s1").expect("rows");
        let demoted = rows
            .iter()
            .filter(|row| row.policy_status == jsscan_policy::STATUS_DEMOTED)
            .count();
        assert!(
            demoted >= 1,
            "expected >=1 DEMOTED_PUBLIC row, got statuses: {:?}",
            rows.iter().map(|row| row.policy_status.as_str()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_source_map_original_labels_a_hit_the_ast_left_unnamed() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let mut names = std::collections::HashSet::new();
        names.insert("masterKey".to_string());
        // The AST binds the value to `q` (not a credential word); only the
        // source-map name in the context says what it really is.
        let body = br#"const q = "Xq7bRt2mK9pLwZ4vN8cYdF3gH6j"; // masterKey"#;
        let written = super::scan_and_store(
            &store,
            "s1",
            "https://a.test/app.js",
            body,
            &names,
        );
        assert!(written >= 1);
        let rows = jsscan_store::load_secrets(&store, "s1").expect("rows");
        assert!(
            rows.iter().any(|row| row.r#type == "labelled_credential"),
            "{:?}",
            rows.iter().map(|row| &row.r#type).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_js_url_gets_the_binding_label_pass() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let names = std::collections::HashSet::new();
        let body = br#"const masterKey = "Xq7bRt2mK9pLwZ4vN8cYdF3gH6j";"#;
        let written = super::scan_and_store(
            &store,
            "s1",
            "https://a.test/app.js",
            body,
            &names,
        );
        assert!(written >= 1);
        let rows = jsscan_store::load_secrets(&store, "s1").expect("rows");
        assert!(
            rows.iter().any(|row| row.r#type == "labelled_credential"),
            "{:?}",
            rows.iter().map(|row| &row.r#type).collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_ast_window_fills_the_sink_and_symbol_columns() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let names = std::collections::HashSet::new();
        // No space after `{`: the window classifier reads the delimiter that
        // directly precedes the key, which is the minified shape it targets.
        let body = br#"const cfg = {githubToken: "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" };"#;
        let written = super::scan_and_store(
            &store,
            "s1",
            "https://a.test/app.js",
            body,
            &names,
        );
        assert!(written >= 1);

        let rows = jsscan_store::load_secrets(&store, "s1").expect("rows");
        let row = rows
            .iter()
            .find(|row| row.r#type == "github_token")
            .expect("github token row");
        assert_eq!(row.ast_sink_type, "OBJECT_PROP");
        assert!(
            row.enclosing_symbol_path.contains("githubToken"),
            "the property path is the symbol: {:?}",
            row.enclosing_symbol_path
        );
    }

    #[test]
    fn a_typed_key_is_never_demoted_by_tier0() {
        // Tier 0 only ever touches the unnamed high_entropy_string family.
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let names = std::collections::HashSet::new();
        let body = br#"const k = "sk_live_51H7examplevalue0123456789abcdef";"#;
        let written = super::scan_and_store(
            &store,
            "s1",
            "https://a.test/app.js",
            body,
            &names,
        );
        assert!(written >= 1, "the typed key was detected and stored");

        let rows = jsscan_store::load_secrets(&store, "s1").expect("rows");
        assert!(
            rows.iter()
                .all(|row| row.policy_status != jsscan_policy::STATUS_DEMOTED),
            "typed findings must keep their status: {:?}",
            rows.iter()
                .map(|row| (&row.r#type, &row.policy_status))
                .collect::<Vec<_>>()
        );
    }
}
