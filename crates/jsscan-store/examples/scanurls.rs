//! Print one page of a scan's URLs, for the parity gate.
//!
//!   cargo run -q -p jsscan-store --example scanurls -- /tmp/gate/scans.db <scan-id> [filter]

use anyhow::Result;
use jsscan_store::{
    get_url_page_by_host, load_exclusions, load_hosts, load_url_exclusions, Store, UrlPageArgs,
};
use serde_json::json;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let db = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: scanurls <scans.db> <scan-id> [filter]"))?;
    let scan_id = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: scanurls <scans.db> <scan-id> [filter]"))?;
    let filter = args.next().unwrap_or_default();

    let store = Store::open(&db)?;
    let url_excluded = load_url_exclusions(&store, &scan_id)?;
    let host_excluded = load_exclusions(&store, &scan_id)?;
    let hosts = load_hosts(&store, &scan_id)?;

    // The gate compares against the dashboard's default endpoint, which pages
    // in host units — limit 20 means 20 subdomains and every URL they own.
    let page = get_url_page_by_host(
        &store,
        &UrlPageArgs {
            scan_id: &scan_id,
            url_excluded: &url_excluded,
            host_excluded: &host_excluded,
            hosts: &hosts,
            offset: 0,
            limit: 20,
            filter: &filter,
            search: "",
            sort: "",
            max_urls_per_host: 0,
        },
    )?;

    let summary = json!({
        "filter": filter,
        "total": page.total,
        "total_urls": page.total_urls,
        "returned": page.items.len(),
        "out_of_scope_marked": page.items.iter().filter(|row| row.out_of_scope).count(),
        "items": page.items.iter().map(|row| json!({
            "host": row.host,
            "url": row.url,
            "kind": row.kind,
            "out_of_scope": row.out_of_scope,
        })).collect::<Vec<_>>(),
    });

    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}
