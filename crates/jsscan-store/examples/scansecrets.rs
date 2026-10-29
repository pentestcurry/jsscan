//! Print a scan's secret rollup and row count, for the parity gate.
//!
//! The Go dashboard serves the same numbers: `secret_rollup` on
//! `GET /api/scans/{id}` and the rows on `GET /api/scans/{id}/secrets`.
//!
//!   cargo run -q -p jsscan-store --example scansecrets -- /tmp/gate/scans.db <scan-id>

use anyhow::Result;
use jsscan_store::{load_secrets, secret_rollup, secret_verdict_counts, Store};

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let db = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: scansecrets <scans.db> <scan-id>"))?;
    let scan_id = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: scansecrets <scans.db> <scan-id>"))?;

    let store = Store::open(&db)?;
    let rollup = secret_rollup(&store, &scan_id)?;
    let (checked, live, not_confirmed) = secret_verdict_counts(&store, &scan_id)?;
    let rows = load_secrets(&store, &scan_id)?;

    println!("{}", serde_json::to_string_pretty(&rollup)?);

    // Not part of secret_rollup: the row list and the verdict split travel on
    // their own endpoints in Go, so they are reported separately here.
    eprintln!("rows={}", rows.len());
    eprintln!("verdicts checked={checked} live={live} not_confirmed={not_confirmed}");
    if let Some(first) = rows.first() {
        eprintln!(
            "first={}\t{}\t{}",
            first.r#type,
            first.severity,
            first.value.chars().take(16).collect::<String>()
        );
    }
    Ok(())
}
