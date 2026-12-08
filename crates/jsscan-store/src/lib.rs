//! SQLite persistence, ported from `internal/platform`.
//!
//! The schema is a compatibility contract with every store the Go binary has
//! already written: 20 tables, no version table, migrations that run on every
//! open and are made idempotent by `IF NOT EXISTS` plus deliberately swallowed
//! duplicate-column errors. The port keeps all of that. Rewriting it into a
//! clean migration framework would be a different project with a different
//! risk: it would have to prove it upgrades 65 real scans, and this one only
//! has to prove it produces the same bytes.

pub mod agent;
pub mod engagements;
pub mod exclude;
pub mod hosts;
pub mod migrate;
pub mod netvapt;
pub mod read_authdiff;
pub mod read_evidence;
pub mod read_findings;
pub mod read_scan;
pub mod read_secrets;
pub mod read_table;
pub mod read_url_page;
pub mod read_urls;
pub mod scans;
pub mod schedule;
pub mod schema;
pub mod scope;
pub mod store;
pub mod store_sources;
pub mod text;
pub mod vdp;
pub mod write;

pub use agent::{AgentEvent, AGENT_EVENT_LOG_CAP};
pub use exclude::{parse_exclude_text, parse_url_exclude_text};
pub use netvapt::{NetHost, NetPort, NetRun};
pub use read_authdiff::load_authdiff;
pub use read_evidence::{
    evidence_runs, get_evidence, get_evidence_summary, load_evidence, EvidenceFilter, EvidenceRun,
    EvidenceSummary,
};
pub use read_findings::{load_findings, load_findings_with_rollup, FindingRollup};
pub use read_scan::{
    auth_configured, auth_cookies, evidence_count, load_exclusions, load_hosts, load_names,
    load_nuclei, load_params, load_params_limited, scan_domain,
};
pub use read_secrets::{
    load_secrets, load_secrets_limited, secret_rollup, secret_verdict_counts, SecretFilter,
};
pub use read_table::{load_module_exports, load_source_names, load_table};
pub use read_url_page::{
    apply_url_exclusions, get_url_page, get_url_page_by_host, mark_unscanned_urls, UrlPageArgs,
};
pub use read_urls::{
    count_route_endpoints, load_url_exclusions, load_urls, out_of_scope_expression, summarize_urls,
    url_exclusion_parts,
};
pub use scans::{clear_crawl, delete_scan, save_crawl_summary, SCAN_SCOPED_TABLES};
pub use schedule::MAX_CRAWL_FRONTIER_ITEMS;
pub use scope::{apply_host_exclusions, derived_exclusions, host_summary};
pub use store::{Db, ReadPool, Store};
pub use store_sources::{source_reliability, SourceReliabilityEntry};
pub use vdp::{StoredVdpRecord, VdpRecordSummary};
pub use write::{
    insert_evidence, insert_module_exports, insert_source_names, mark_evidence_verified,
    mark_route_verified, merge_names, record_evidence_run, set_enum_summary,
    set_route_probe_status, BatchWriter, ModuleExportRow, DEFAULT_BATCH_SIZE,
    DEFAULT_FLUSH_INTERVAL,
};
