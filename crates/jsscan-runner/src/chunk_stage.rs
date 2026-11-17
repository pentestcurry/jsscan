//! The chunk pass: fetch the files a bundle loads lazily.
//!
//! A bundle's runtime names the chunks it pulls on demand, and that is where a feature's own
//! API calls live. The crawl reached the entry bundles; this follows one level of what they
//! name, bounded per run.
//!
//! **Divergence from Go, recorded:** Go enqueues chunks into the crawl itself, so a chunk can
//! name further chunks and its links can be followed. This fetches and analyses one level
//! after the crawl. Same bodies, same analysis, no recursive discovery.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use jsscan_crawl::fetch::Fetched;
use jsscan_store::Store;

/// At most this many chunks are fetched for one scan.
pub const MAX_CHUNKS_PER_RUN: usize = 200;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChunkOutcome {
    pub requested: usize,
    pub urls: usize,
    pub secrets: usize,
    pub findings: usize,
    pub routes: usize,
    pub params: usize,
}

/// Chunk URLs named by one body, same-host and de-duplicated within it.
pub fn collect_chunks(body: &str, base_url: &str, host: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut candidates = jsscan_crawl::webpack::extract_webpack_chunks(body, base_url);
    candidates.extend(jsscan_crawl::webpack::extract_vite_chunks(body, base_url));
    candidates.extend(jsscan_crawl::nextjs::extract_chunk_urls(body, base_url));

    for candidate in candidates {
        if candidate.is_empty() || candidate.starts_with("webpack-chunk:") {
            // An id without a path is not a URL; counting it is honest, fetching it is not.
            continue;
        }
        let Ok(parsed) = url::Url::parse(&candidate) else {
            continue;
        };
        if parsed.host_str().unwrap_or("") != host {
            continue;
        }
        if seen.insert(candidate.clone()) {
            out.push(candidate);
        }
    }
    out
}

/// Fetch and analyse the chunks, bounded per run.
pub fn run<F>(
    store: &Store,
    scan_id: &str,
    chunks: &[String],
    names: &std::collections::HashSet<String>,
    mut fetch: F,
) -> ChunkOutcome
where
    F: FnMut(&str) -> std::io::Result<Fetched>,
{
    let mut outcome = ChunkOutcome::default();
    let mut seen_signals: HashMap<String, ()> = HashMap::new();
    let mut seen_chunks: HashSet<&str> = HashSet::new();

    for chunk in chunks {
        if outcome.requested >= MAX_CHUNKS_PER_RUN {
            break;
        }
        if !seen_chunks.insert(chunk.as_str()) {
            continue;
        }
        outcome.requested += 1;
        let Ok(fetched) = fetch(chunk) else {
            continue;
        };
        if fetched.status != 200 {
            continue;
        }

        outcome.urls += crate::store_url(store, scan_id, chunk, &fetched);
        outcome.secrets += crate::scan_and_store(store, scan_id, chunk, &fetched.body, names);
        outcome.findings += crate::signals_stage::store_signals(
            store,
            scan_id,
            chunk,
            &fetched.headers,
            &fetched.body,
            &mut seen_signals,
        );

        let text = String::from_utf8_lossy(&fetched.body).to_string();
        outcome.routes += crate::routes::store_routes(store, scan_id, chunk, &text, &[]);
        outcome.params += crate::params::store_params(store, scan_id, chunk, &text);
    }
    let _ = Duration::from_secs(0);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsscan_core::testtemp::TestDir;

    fn store_with_scan(dir: &TestDir) -> Store {
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(serde_json::json!({"domain": "a.test"})).expect("options");
        store.create_scan("k1", &options).expect("create");
        store
    }

    fn fetched(body: &[u8]) -> Fetched {
        Fetched {
            status: 200,
            headers: jsscan_crawl::http1::Head {
                status: 200,
                headers: vec![("content-type".to_string(), "text/javascript".to_string())],
            },
            body: body.to_vec(),
            body_hash: "h".to_string(),
        }
    }

    #[test]
    fn only_same_host_paths_are_collected() {
        let body = r#"{"123":"https://cdn.other.test/x.js"}; __webpack_require__.e(5);"#;
        let chunks = collect_chunks(body, "https://a.test/app.js", "a.test");
        assert!(
            chunks.is_empty(),
            "cross-host and id-only entries are skipped"
        );
    }

    #[test]
    fn a_chunk_is_fetched_analysed_and_stored() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let chunks = collect_chunks(
            r#"import("/assets/lazy-1.js");"#,
            "https://a.test/app.js",
            "a.test",
        );
        assert_eq!(chunks, vec!["https://a.test/assets/lazy-1.js"]);

        let outcome = run(
            &store,
            "k1",
            &chunks,
            &std::collections::HashSet::new(),
            |_url| Ok(fetched(br#"fetch("/api/lazy");"#)),
        );
        assert_eq!(outcome.urls, 1);
        assert!(outcome.routes >= 1, "the chunk's own route is recorded");

        let rows = jsscan_store::read_urls::load_urls(&store, "k1").expect("urls");
        assert!(rows.iter().any(|row| row.url == "/api/lazy"));
    }

    #[test]
    fn the_pass_is_bounded() {
        let dir = TestDir::new();
        let store = store_with_scan(&dir);
        let chunks: Vec<String> = (0..(MAX_CHUNKS_PER_RUN + 50))
            .map(|index| format!("https://a.test/c{index}.js"))
            .collect();
        let outcome = run(
            &store,
            "k1",
            &chunks,
            &std::collections::HashSet::new(),
            |_url| Ok(fetched(b"")),
        );
        assert_eq!(outcome.requested, MAX_CHUNKS_PER_RUN);
    }
}
