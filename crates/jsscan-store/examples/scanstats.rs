//! Print the URL scope statistics for one scan, for the parity gate.
//!
//! The Go dashboard serves the same numbers in `url_scope` on
//! `GET /api/scans/{id}`. Run both against the same store copy and diff:
//!
//!   cargo run -q -p jsscan-store --example scanstats -- /tmp/gate/scans.db <scan-id>
//!   curl -s http://127.0.0.1:8098/api/scans/<scan-id> | jq .url_scope

use anyhow::Result;
use jsscan_store::{count_route_endpoints, load_url_exclusions, summarize_urls, Store};

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let db = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: scanstats <scans.db> <scan-id>"))?;
    let scan_id = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: scanstats <scans.db> <scan-id>"))?;

    let store = Store::open(&db)?;
    let excluded = load_url_exclusions(&store, &scan_id)?;
    let stats = summarize_urls(&store, &scan_id, &excluded)?;
    let (endpoints, rows) = count_route_endpoints(&store, &scan_id)?;

    println!("{}", serde_json::to_string_pretty(&stats)?);
    // Not part of url_scope: the Go reader computes these two for the summary
    // view, so they are printed separately.
    eprintln!(
        "count_route_endpoints: {endpoints} endpoints, {rows} rows; {} url exclusions",
        excluded.len()
    );
    Ok(())
}
