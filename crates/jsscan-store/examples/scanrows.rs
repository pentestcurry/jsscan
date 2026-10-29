//! Print the row counts and first rows of a scan's fan-out, for the parity gate.
//!
//!   cargo run -q -p jsscan-store --example scanrows -- /tmp/gate/scans.db <scan-id>

use anyhow::Result;
use jsscan_store::{
    evidence_count, load_exclusions, load_hosts, load_names, load_nuclei, load_params, Store,
};
use serde_json::json;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let db = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: scanrows <scans.db> <scan-id>"))?;
    let scan_id = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: scanrows <scans.db> <scan-id>"))?;

    let store = Store::open(&db)?;
    let names = load_names(&store, &scan_id)?;
    let hosts = load_hosts(&store, &scan_id)?;
    let params = load_params(&store, &scan_id)?;
    let nuclei = load_nuclei(&store, &scan_id)?;
    let exclusions = load_exclusions(&store, &scan_id)?;
    let evidence = evidence_count(&store, &scan_id)?;

    let summary = json!({
        "names": names.len(),
        "hosts": hosts.len(),
        "params": params.len(),
        "nuclei": nuclei.len(),
        "exclusions": exclusions.len(),
        "evidence": evidence,
        "first_name": names.first().map(|row| row.name.clone()),
        "first_host": hosts.first().map(|row| row.host.clone()),
        "first_param": params.first().map(|row| format!(
            "{}\t{}\t{}\t{}",
            row.host, row.param_name, row.endpoint, row.http_method
        )),
        "first_nuclei": nuclei.first().map(|row| row.template_id.clone()),
    });

    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}
