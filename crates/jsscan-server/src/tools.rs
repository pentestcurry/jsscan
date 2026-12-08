//! `GET /api/tools` — what this machine can run, and how the sources have behaved.
//!
//! Ported from `handleTools`. Availability is measured, not assumed: every registry entry
//! is looked up on PATH, and a binary that is installed somewhere else is named rather than
//! reported missing. Reliability comes from the scans themselves — a source that failed
//! every recent run is marked so, and the dashboard does not pre-check it.

use jsscan_enum::tools::{
    report_kali_tool_status, report_nuclei_status, report_tool_status, PASSIVE_SOURCES,
    RECOMMENDED_PASSIVE_SOURCES, RECOMMENDED_TOOLS,
};
use jsscan_store::Store;
use serde_json::{json, Map, Value};

/// How long one `/api/tools` answer is reused. Availability comes from PATH
/// lookups and a `nuclei -version` subprocess, so asking on every panel load
/// costs more than the answer can change.
pub const CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(600);

pub fn handler(store: Option<&Store>) -> crate::Response {
    let reliability = match store {
        Some(store) => match jsscan_store::source_reliability(store, 20) {
            Ok(entries) => {
                serde_json::to_value(entries).unwrap_or_else(|_| Value::Object(Map::new()))
            }
            Err(error) => {
                eprintln!("source reliability: {error}");
                Value::Object(Map::new())
            }
        },
        None => Value::Object(Map::new()),
    };

    crate::Response::json(
        200,
        json!({
            "registry": report_tool_status(),
            "kali": report_kali_tool_status(),
            "nuclei": report_nuclei_status(),
            "passive": PASSIVE_SOURCES,
            "recommended": {
                "passive": RECOMMENDED_PASSIVE_SOURCES,
                "tools": RECOMMENDED_TOOLS,
            },
            "reliability": reliability,
        }),
    )
}
