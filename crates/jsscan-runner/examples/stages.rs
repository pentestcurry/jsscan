//! Where the per-page time goes, once the body is in hand.
//!
//! Run: `cargo run --release --example stages -p jsscan-runner -- https://www.iana.org/`
//!
//! The network measurement said a fetch is 0.2–0.5 s and the crawl spends ~1.4 s per
//! page, so this times the three candidates for the remainder: the secrets registry,
//! the URL write, and the finding write.

use std::time::{Duration, Instant};

use jsscan_net::client::{profile, Stage};

fn temp_store() -> (jsscan_store::Store, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!("jsscan-stages-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    (jsscan_store::Store::open(&path).expect("open"), path)
}

fn main() {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "https://www.iana.org/about".to_string());
    let crawl = profile(Stage::Crawl, 20);
    let user_agent = "jsscan/0.1 (stages)";

    let fetched = match jsscan_crawl::fetch(&url, &crawl, user_agent) {
        Ok(fetched) => fetched,
        Err(error) => {
            eprintln!("fetch failed: {error}");
            return;
        }
    };
    println!("url: {url}  body: {} bytes", fetched.body.len());

    let start = Instant::now();
    let hits = jsscan_secrets::extract(&fetched.body, &url);
    let extract_time = start.elapsed();

    let start = Instant::now();
    let scanned = jsscan_crawl::scan_body(&url, &fetched.body);
    let scan_time = start.elapsed();

    let (store, path) = temp_store();
    let options: jsscan_core::model::Options =
        serde_json::from_value(serde_json::json!({ "domain": "a.test" })).expect("options");
    store.create_scan("timing", &options).expect("create");

    let start = Instant::now();
    let written = jsscan_runner::store_url(&store, "timing", &url, &fetched);
    let url_write_time = start.elapsed();

    let start = Instant::now();
    let stored = jsscan_runner::scan_and_store(
        &store,
        "timing",
        &url,
        &fetched.body,
        &std::collections::HashSet::new(),
    );
    let secret_write_time = start.elapsed();

    // Five writes, to see whether the cost is per transaction or per first use.
    let start = Instant::now();
    for index in 0..5 {
        let page = format!("{url}?n={index}");
        let _ = jsscan_runner::store_url(&store, "timing", &page, &fetched);
    }
    let five_writes = start.elapsed();

    println!();
    println!("| stage | time |");
    println!("| --- | --- |");
    println!(
        "| secrets::extract ({} hits) | {extract_time:.1?} |",
        hits.len()
    );
    println!("| scan_body ({} hits) | {scan_time:.1?} |", scanned.len());
    println!("| store_url (1 write) | {url_write_time:.1?} |");
    println!(
        "| scan_and_store ({} rows) | {secret_write_time:.1?} |",
        stored
    );
    println!("| store_url x5 | {five_writes:.1?} |");
    println!("| per-write average | {:.1?} |", five_writes / 5);
    println!("| written | {written} |");

    let _ = std::fs::remove_file(&path);
    std::thread::sleep(Duration::from_millis(1));
}
