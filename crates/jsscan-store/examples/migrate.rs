//! Create or migrate a store and report the table count.
//!
//! Exists for the Phase 1 gate, which compares `sqlite3 .schema` between a
//! store the Go binary created and one this port created:
//!
//!   cargo run -q -p jsscan-store --example migrate -- /tmp/rust-schema.db
//!   sqlite3 /tmp/rust-schema.db .schema > /tmp/rust.schema
//!
//! Opening an existing database applies the same migration the server applies
//! on start, so this doubles as "does the port upgrade this store cleanly".

fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).ok_or_else(|| {
        anyhow::anyhow!("usage: migrate <path/to/scans.db>  (creates or migrates)")
    })?;

    let store = jsscan_store::Store::open(&path)?;
    let tables: i64 = store.read_db().query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        [],
        |row| row.get(0),
    )?;
    println!("{}: {tables} tables", store.path().display());
    Ok(())
}
