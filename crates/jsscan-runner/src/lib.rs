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
use jsscan_store::Store;
use serde_json::json;

mod auth_stage;
mod pipeline;
mod stages;

use pipeline::run_pipeline;
pub use stages::{replay_auth, scan_and_store, store_url, store_url_as};

/// What a scan needs from the request.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub domain: String,
    pub max_requests: u64,
    /// Run the passive sources before crawling. Off by default: it spends four API
    /// calls, and a scan that did not ask for enumeration should not pay for them.
    pub enumerate: bool,
    /// Run the live-probe stage after enumeration. `false` is an enum-only scan:
    /// names are stored, then the run ends with a warning and no host is probed
    /// (Go's `!opts.Live` branch). Defaults true (see the manual `Default` impl —
    /// an omitted wire key means "probe", not "enumerate only").
    pub live: bool,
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
    /// Crawl fetch workers. `0` means the engine default (20, Go's count).
    pub workers: usize,
    /// Stop the crawl after this many consecutive pages that added no new
    /// secrets, routes or parameters. 0 disables the gate.
    pub stall_pages: u32,
    /// Skip the live-probe stage and crawl the seeds as given. Set when a
    /// resume continues a scan that already stopped during the crawl: the
    /// stored alive hosts are the seeds, and re-probing them burns minutes
    /// for no gain (Go's StageCrawling resume goes straight to runCrawl).
    pub skip_live: bool,
    /// Collect independent evidence (OpenAPI specs + targeted Wayback) after
    /// the crawl, so the Evidence tab is populated without a manual click.
    /// Bounded: at most 25 hosts, passive archive sources only by default.
    pub collect_evidence: bool,
    /// Resume a scan that stopped mid-probe: the seeds are only the pending
    /// names, and the live stage merges the already-answered host rows back
    /// in before saving (Go's resumeLive keeps `kept` the same way).
    pub probe_resume: bool,
    /// The scan opted into unlimited crawling. Lifts the restricted-host
    /// fetch-budget cap like every other budget (Go's opts.Unlimited gate in
    /// takeFetchSlot).
    pub unlimited: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            domain: String::new(),
            max_requests: 0,
            enumerate: false,
            // true, matching the wire default: an omitted `live` key probes.
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
        }
    }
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
    /// Mined JS routes the route-confirmation pass marked present.
    pub routes_verified: usize,
    /// Nuclei findings stored by the post-crawl pass.
    pub nuclei: usize,
}

/// Run a scan whose pages come from `fetch`.
pub fn run_scan<F>(
    store: &Store,
    scan_id: &str,
    options: &ScanOptions,
    seeds: &[String],
    fetch: F,
) -> anyhow_like::Result<ScanReport>
where
    F: Fn(&str) -> std::io::Result<Fetched> + Send + Sync,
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
    F: Fn(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send + Sync,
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
    F: Fn(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send + Sync,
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
    F: Fn(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send + Sync,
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
    F: Fn(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send + Sync,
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
    F: Fn(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send + Sync,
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
    F: Fn(&str, &[(String, String)]) -> std::io::Result<Fetched> + Send + Sync,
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

pub mod archive_stage;
pub mod chunk_stage;
pub mod config_stage;
pub mod evidence_stage;
/// A tiny result alias so this crate does not pull in a dependency for one type.
pub mod enumerate;
pub mod graphql_stage;
pub mod hub;
pub mod judge;
pub mod live;
pub mod nuclei;
pub mod params;
pub mod route_verify;
pub mod routes;
pub mod signals_stage;
pub mod supervisor;
pub mod tools;
pub mod verify;
pub mod wasm_stage;
pub mod ws_stage;
pub use hub::{Hub, Publisher, StreamEvent, Subscription};
pub use supervisor::{Completion, Fetch, Job, Post, Queue};

/// Append warnings to a scan's stored list, deduplicating by exact text.
///
/// A failed READ must not fall back to an empty list: writing that back would
/// erase the warnings an earlier stage already recorded, so a read error skips
/// the write entirely. A failed write is logged — the producing stage keeps
/// running either way, since a lost warning must never become a lost scan.
pub(crate) fn append_warnings(store: &Store, scan_id: &str, new_warnings: &[String]) {
    let mut existing = match store.warnings(scan_id) {
        Ok(list) => list,
        Err(error) => {
            eprintln!(
                "warnings not read for {scan_id}, leaving the stored list untouched: {error}"
            );
            return;
        }
    };
    let before = existing.len();
    for warning in new_warnings {
        if !existing.iter().any(|w| w == warning) {
            existing.push(warning.clone());
        }
    }
    if existing.len() == before {
        return;
    }
    if let Err(error) = store.set_warnings(scan_id, Some(&existing)) {
        eprintln!("warnings not stored for {scan_id}: {error}");
    }
}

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

        let written = scan_and_store(
            &store,
            "scan1",
            "https://a.test/app.js",
            &token_body(),
            &std::collections::HashSet::new(),
        );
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
        let written = scan_and_store(
            &store,
            "scan-pub",
            "https://a.test/app.js",
            body,
            &std::collections::HashSet::new(),
        );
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
    fn an_enum_only_scan_ends_done_not_crawling() {
        let (store, path) = temp_store("enum-only");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 10,
            enumerate: false,
            live: false,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
        };

        let report = run_scan(&store, "scan-enum-only", &options, &[], |_| {
            panic!("an enum-only scan must not fetch")
        })
        .expect("scan");
        assert_eq!(report.pages, 0);

        let scan = jsscan_store::read_scan::load_scan_row(&store, "scan-enum-only")
            .expect("row")
            .expect("some");
        assert_eq!(
            scan.status.to_lowercase(),
            "done",
            "the early return must still write the terminal status"
        );
        assert!(
            scan.warnings.iter().any(|warning| warning.contains("live check skipped")),
            "{:?}",
            scan.warnings
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_post_crawl_resume_does_not_crawl_again() {
        let (store, path) = temp_store("post-crawl-resume");
        let options: Options =
            serde_json::from_value(json!({"domain": "a.test"})).expect("options");
        store.create_scan("scan-post", &options).expect("create");
        store
            .set_stopped_stage("scan-post", "post-crawl")
            .expect("marker");

        let scan_options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 10,
            enumerate: false,
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: true,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
        };

        let report = run_scan(&store, "scan-post", &scan_options, &[], |_| {
            panic!("a post-crawl resume must not fetch")
        })
        .expect("scan");
        assert_eq!(report.pages, 0);

        let scan = jsscan_store::read_scan::load_scan_row(&store, "scan-post")
            .expect("row")
            .expect("some");
        assert_eq!(scan.stopped_stage, "", "the marker is consumed once");
        assert_eq!(scan.status.to_lowercase(), "done");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_embedded_source_is_scanned_and_attributed_to_the_original_file() {
        let (store, path) = temp_store("sourcemap");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 5,
            enumerate: false,
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
    fn the_stall_gate_credits_a_page_that_yields_findings() {
        // Go (crawl.go:1600-1640): a visit resets the streak when the items it
        // emitted are non-zero. The port once required `seen_bodies.insert(..) &&
        // (deltas)` — `insert` is true only for a REPEAT body — so a page that
        // genuinely produced findings answered false and counted as empty. That
        // stopped healthy upstox crawls at 20 pages with 306 scripts still queued.
        let (store, path) = temp_store("stall-productive");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 40,
            enumerate: false,
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 3,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
        };
        let seeds: Vec<String> = (0..10).map(|i| format!("https://a.test/p{i}.js")).collect();

        run_scan(&store, "scan-stall-productive", &options, &seeds, |url| {
            // Each page is a distinct bundle carrying its OWN token, so every visit
            // adds a new secret — the streak must reset every time.
            let n = url.chars().filter(char::is_ascii_digit).collect::<String>();
            Ok(Fetched {
                status: 200,
                headers: jsscan_crawl::http1::Head {
                    status: 200,
                    headers: vec![(
                        "content-type".to_string(),
                        "application/javascript".to_string(),
                    )],
                },
                body: format!(
                    "const t = \"ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r{};\";",
                    n.chars().next().unwrap_or('8')
                )
                .into_bytes(),
                body_hash: url.to_string(),
            })
        })
        .expect("scan");

        let warnings = store.warnings("scan-stall-productive").expect("warnings");
        assert!(
            !warnings.iter().any(|w| w.contains("stall_pages")),
            "a crawl whose pages keep producing findings must not trip the stall gate: {warnings:?}"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_stall_gate_still_stops_a_crawl_that_cannot_produce_anything() {
        // The gate must keep working: identical bodies, no rows extracted, so the
        // streak must reach stall_pages and stop the run early. Bare seed roots
        // are exempt (engine.rs: an empty root says only that this host's root
        // is bare), so the seeds must be pages with discovered children —
        // children carry the parent URL as their source and are what the gate
        // watches. A seed page linking to 20 empty leaves: the leaves are the
        // streak, and the gate must trip inside them.
        let (store, path) = temp_store("stall-repeat");
        let options = ScanOptions {
            domain: "b.test".to_string(),
            max_requests: 50,
            enumerate: false,
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 3,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
        };
        // Seed page -> one depth-1 page -> 20 depth-2 leaves, all empty.
        // Seeds and the first ring are exempt from the stall streak (root
        // exploration); the leaves are not, so the gate must trip after 3.
        let seeds = vec!["https://b.test/index.html".to_string()];
        let leaf_links: String = (0..20)
            .map(|i| format!(r#"<a href="/q{i}">q{i}</a>"#))
            .collect();

        let report = run_scan(&store, "scan-stall-repeat", &options, &seeds, |url| {
            let body = if url.ends_with("/index.html") {
                b"<html><body><a href=\"/mid\">mid</a></body></html>".to_vec()
            } else if url.ends_with("/mid") {
                format!("<html><body>{leaf_links}</body></html>").into_bytes()
            } else {
                b"<html><body>static</body></html>".to_vec()
            };
            Ok(Fetched {
                status: 200,
                headers: jsscan_crawl::http1::Head {
                    status: 200,
                    headers: vec![("content-type".to_string(), "text/html".to_string())],
                },
                body,
                body_hash: "identical".to_string(),
            })
        })
        .expect("scan");

        assert!(
            report.pages < 21,
            "a crawl with nothing new to find must stop before exhausting the queue, saw {} pages",
            report.pages
        );
        let warnings = store.warnings("scan-stall-repeat").expect("warnings");
        assert!(
            warnings.iter().any(|w| w.contains("stall_pages")),
            "the stop must be explained in the scan's warnings: {warnings:?}"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_crawled_script_is_stored_with_kind_js_not_page() {
        let (store, path) = temp_store("js-kind");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 5,
            enumerate: false,
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
        };

        run_scan(
            &store,
            "scan-js-kind",
            &options,
            &["https://a.test/app.js".to_string(), "https://a.test/page".to_string()],
            |url| {
                let (content_type, body): (&str, &[u8]) = if url.ends_with(".js") {
                    ("application/javascript", b"var a = 1;")
                } else {
                    ("text/html", b"<html><body>page</body></html>")
                };
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), content_type.to_string())],
                    },
                    body: body.to_vec(),
                    body_hash: url.to_string(),
                })
            },
        )
        .expect("scan");

        let rows = jsscan_store::read_urls::load_urls(&store, "scan-js-kind").expect("urls");
        let script = rows
            .iter()
            .find(|row| row.url.ends_with("/app.js"))
            .expect("script row");
        assert_eq!(
            script.kind.to_lowercase(),
            "js",
            "the URI tab filters scripts by kind, so a crawled bundle must not be labelled a page"
        );
        let page = rows
            .iter()
            .find(|row| row.url.ends_with("/page"))
            .expect("page row");
        assert_eq!(page.kind.to_lowercase(), "page", "an HTML document stays a page");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_non_embedded_source_is_fetched_and_scanned() {
        let (store, path) = temp_store("fetch-src");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 5,
            enumerate: false,
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: vec![("authorization".to_string(), "Bearer t".to_string())],
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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

        let written = scan_and_store(
            &store,
            "scan2",
            "https://a.test/",
            b"<html>hi</html>",
            &std::collections::HashSet::new(),
        );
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: true,
            workers: 0,
            stall_pages: 0,
            skip_live: false,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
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
            live: true,
                auth_headers: Vec::new(),
                second_headers: Vec::new(),
                archived_bundles: false,
                workers: 0,
                stall_pages: 0,
                skip_live: false,
                collect_evidence: false,
            probe_resume: false,
                unlimited: false,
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
            live: true,
                auth_headers: Vec::new(),
                second_headers: Vec::new(),
                archived_bundles: false,
                workers: 0,
                stall_pages: 0,
                skip_live: false,
                collect_evidence: false,
            probe_resume: false,
                unlimited: false,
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
            live: true,
                auth_headers: Vec::new(),
                second_headers: Vec::new(),
                archived_bundles: false,
                workers: 0,
                stall_pages: 0,
                skip_live: false,
                collect_evidence: false,
            probe_resume: false,
                unlimited: false,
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

    #[test]
    fn a_stall_stop_persists_its_reason_and_keeps_the_crawl_stage() {
        let (store, path) = temp_store("stall");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 20,
            enumerate: false,
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 1,
            stall_pages: 2,
            // Crawl the seeds as given: no live stage, and the injected fetch
            // answers every request, so the run never touches the network.
            skip_live: true,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
        };
        // Seed page -> depth-1 page -> six depth-2 leaves: bare seed roots
        // and the first ring are exempt from the stall streak (engine.rs),
        // so the streak must come from the leaves.
        let seeds = vec!["https://a.test/index.html".to_string()];
        let links: String = (1..=6)
            .map(|n| format!(r#"<a href="/p{n}">p{n}</a>"#))
            .collect();
        run_scan_with_resolver(
            &store,
            "scan-stall",
            &options,
            &seeds,
            &|_host: &str| Vec::new(),
            |url, _headers| {
                let body = if url.ends_with("/robots.txt") {
                    b"User-agent: *\nAllow: /\n".to_vec()
                } else if url.ends_with("/index.html") {
                    b"<html><body><a href=\"/mid\">mid</a></body></html>".to_vec()
                } else if url.ends_with("/mid") {
                    format!("<html><body>{links}</body></html>").into_bytes()
                } else {
                    // Every leaf has a distinct body, so each visit is new —
                    // it just yields no secrets, routes or parameters, which is
                    // what counts the stall gate up.
                    format!("<html><body>page {url}</body></html>").into_bytes()
                };
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), "text/html".to_string())],
                    },
                    body,
                    body_hash: url.to_string(),
                })
            },
        )
        .expect("scan");

        let scan = jsscan_store::read_scan::load_scan_row(&store, "scan-stall")
            .expect("row")
            .expect("some");
        assert_eq!(
            scan.status.to_lowercase(),
            "stopped",
            "a stall stop is still a stop, not a failure: {scan:?}"
        );
        assert_eq!(scan.stopped_stage, "crawling");
        let expected_warning = "crawl: stopped after 2 consecutive pages with no new \
            findings (stall_pages=2)";
        assert_eq!(
            scan.error,
            format!("stopped — partial crawl kept ({expected_warning})"),
            "the stopped message is exactly the stall warning, whole and unabridged"
        );
        let warnings = store.warnings("scan-stall").unwrap_or_default();
        assert!(
            warnings.iter().any(|warning| warning == expected_warning),
            "the stall reason is persisted verbatim as a warning: {warnings:?}"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_non_stall_crawl_stop_keeps_the_plain_message_byte_for_byte() {
        let (store, path) = temp_store("crawlstop");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 20,
            enumerate: false,
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 1,
            // The stall gate is off, so this stop can only come from the
            // operator's cancel token — the pipeline's None arm.
            stall_pages: 0,
            // Crawl the seeds as given: no live stage, and the injected fetch
            // answers every request, so the run never touches the network.
            skip_live: true,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
        };
        let seeds: Vec<String> = (1..=6)
            .map(|n| format!("https://a.test/p{n}"))
            .collect();
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cancel_in_fetch = std::sync::Arc::clone(&cancel);
        let seen_in_fetch = std::sync::Arc::clone(&seen);
        run_scan_cancellable(
            &store,
            "scan-crawl-stop",
            &options,
            &seeds,
            None,
            std::sync::Arc::clone(&cancel),
            move |url, _headers| {
                // Flip the token once the crawl is under way: an operator stop
                // mid-crawl, with no pages left to stall on.
                if seen_in_fetch.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 2 {
                    cancel_in_fetch.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                let body = if url.ends_with("/robots.txt") {
                    b"User-agent: *\nAllow: /\n".to_vec()
                } else {
                    format!("<html><body>page {url}</body></html>").into_bytes()
                };
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), "text/html".to_string())],
                    },
                    body,
                    body_hash: url.to_string(),
                })
            },
        )
        .expect("scan");

        let scan = jsscan_store::read_scan::load_scan_row(&store, "scan-crawl-stop")
            .expect("row")
            .expect("some");
        assert_eq!(
            scan.status.to_lowercase(),
            "stopped",
            "an operator stop mid-crawl is still a stop, not a failure: {scan:?}"
        );
        assert_eq!(scan.stopped_stage, "crawling");
        // Locked byte-for-byte so a future edit to the stopped message cannot
        // drift the non-stall wording silently.
        assert_eq!(scan.error, "stopped — partial crawl kept");
        let warnings = store.warnings("scan-crawl-stop").unwrap_or_default();
        assert!(
            !warnings.iter().any(|warning| warning.contains("stall")),
            "a non-stall stop persists no stall warning: {warnings:?}"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_stop_captures_the_pending_frontier_for_the_resume() {
        // A stop must save the URLs it had discovered but not fetched; without
        // this the resume restarts from the host seeds and re-fetches everything
        // already seen. A clean finish must leave no stale frontier to replay.
        let (store, path) = temp_store("frontier");
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 50,
            enumerate: false,
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 1,
            stall_pages: 0,
            skip_live: true,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
        };
        let seeds = vec!["https://a.test/".to_string()];
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cancel_in_fetch = std::sync::Arc::clone(&cancel);
        let seen_in_fetch = std::sync::Arc::clone(&seen);
        run_scan_cancellable(
            &store,
            "scan-frontier",
            &options,
            &seeds,
            None,
            std::sync::Arc::clone(&cancel),
            move |url, _headers| {
                if seen_in_fetch.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 1 {
                    cancel_in_fetch.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                let body = if url.ends_with("/robots.txt") {
                    b"User-agent: *\nAllow: /\n".to_vec()
                } else {
                    // The root names many children; the stop lands before they are
                    // fetched, so they must appear in the captured frontier.
                    let links: String = (1..=5)
                        .map(|n| format!(r#"<a href="/p{n}">p{n}</a>"#))
                        .collect();
                    format!("<html><body>{links}</body></html>").into_bytes()
                };
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), "text/html".to_string())],
                    },
                    body,
                    body_hash: url.to_string(),
                })
            },
        )
        .expect("scan");

        let frontier = store.crawl_frontier("scan-frontier").expect("frontier");
        assert!(
            !frontier.is_empty(),
            "a stopped crawl must keep its pending queue for the resume"
        );
        assert!(
            frontier.iter().any(|item| item.url.contains("/p")),
            "the captured frontier holds the discovered-but-unfetched pages: {frontier:?}"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_clean_crawl_finish_clears_the_frontier() {
        let (store, path) = temp_store("frontier-clear");
        // Seed a stale frontier from an imaginary earlier stop.
        let stale = jsscan_crawl::frontier::FrontierItem {
            url: "https://a.test/stale".to_string(),
            host: "a.test".to_string(),
            scheme: "https".to_string(),
            source: "link".to_string(),
            depth: 1,
            priority: 1,
        };
        let options = ScanOptions {
            domain: "a.test".to_string(),
            max_requests: 10,
            enumerate: false,
            live: true,
            auth_headers: Vec::new(),
            second_headers: Vec::new(),
            archived_bundles: false,
            workers: 1,
            stall_pages: 0,
            skip_live: true,
            collect_evidence: false,
            probe_resume: false,
            unlimited: false,
        };
        store
            .create_scan("scan-finish", &Default::default())
            .expect("create");
        store
            .set_crawl_frontier("scan-finish", &[stale])
            .expect("seed");
        run_scan_cancellable(
            &store,
            "scan-finish",
            &options,
            &["https://a.test/".to_string()],
            None,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            move |url, _headers| {
                Ok(Fetched {
                    status: 200,
                    headers: jsscan_crawl::http1::Head {
                        status: 200,
                        headers: vec![("content-type".to_string(), "text/html".to_string())],
                    },
                    body: format!("<html><body>page {url}</body></html>").into_bytes(),
                    body_hash: url.to_string(),
                })
            },
        )
        .expect("scan");
        assert!(
            store.crawl_frontier("scan-finish").expect("frontier").is_empty(),
            "a finished run must clear the frontier so it is never replayed"
        );
        let _ = std::fs::remove_file(&path);
    }
}
