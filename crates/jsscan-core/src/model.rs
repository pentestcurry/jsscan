//! The platform's data shapes.
//!
//! These are the types the store writes and the API serves, ported field for
//! field from `internal/platform/types.go`. Two rules carried over:
//!
//! - **JSON is part of the contract.** `options_json`, `warnings_json`,
//!   `progress_json` and friends are stored text that the dashboard already
//!   parses, so the serde attributes mirror the Go struct tags exactly
//!   (`omitempty` → `skip_serializing_if`).
//! - **Foreign configuration stays opaque for now.** `auth_config`,
//!   `secondary_auth` and `nuclei` belong to packages that are not ported yet;
//!   they are `serde_json::Value` here, which round-trips them without inventing
//!   a shape the auth crate will later contradict.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Queued,
    Enumerating,
    Probing,
    Crawling,
    Stopped,
    Done,
    Error,
    Cancelled,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Queued => "queued",
            Status::Enumerating => "enumerating",
            Status::Probing => "probing",
            Status::Crawling => "crawling",
            Status::Stopped => "stopped",
            Status::Done => "done",
            Status::Error => "error",
            Status::Cancelled => "cancelled",
        }
    }

    /// A status that ends the run and stamps `finished_at`.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Status::Done | Status::Error | Status::Cancelled | Status::Stopped
        )
    }

    pub fn parse(value: &str) -> Option<Status> {
        Some(match value {
            "queued" => Status::Queued,
            "enumerating" => Status::Enumerating,
            "probing" => Status::Probing,
            "crawling" => Status::Crawling,
            "stopped" => Status::Stopped,
            "done" => Status::Done,
            "error" => Status::Error,
            "cancelled" => Status::Cancelled,
            _ => return None,
        })
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn default_true() -> bool {
    true
}

/// What the UI/API posts to start a scan.
/// Crawl stall gate default: 0 in stored options means "never stall", which
/// lets a crawl loop silently for hours. The pipeline substitutes this when the
/// stored value is 0; an explicit stored value is always honoured.
///
/// 50, measured on upstox.com (2026-12-06): at 10 the crawl stopped after
/// reaching only 42 of 118 alive hosts — SPA estates interleave barren pages
/// between productive ones, so a tight gate truncates real coverage. 10 was
/// sized for single-host sites.
pub const DEFAULT_STALL_PAGES: u32 = 50;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Options {
    #[serde(default)]
    pub domain: String,
    /// An operator-supplied link to the disclosure policy governing this scan.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy_url: String,
    /// Ask a fresh live stage to auto-draft the harness policy file. Only the
    /// dashboard start handler sets it; a scan start can never rewrite the
    /// agent's own policy.
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_policy: bool,
    #[serde(
        default,
        deserialize_with = "null_as_empty_vec",
        serialize_with = "empty_vec_as_null"
    )]
    pub sources: Vec<String>,
    #[serde(
        default,
        deserialize_with = "null_as_empty_vec",
        serialize_with = "empty_vec_as_null"
    )]
    pub tools: Vec<String>,
    /// The dashboard's live checkbox is checked by default. An omitted key means
    /// "probe", not "enumerate only"; an explicit false stays an enum-only scan.
    #[serde(default = "default_true")]
    pub live: bool,
    /// The jsdetect pack this scan was created against. Go pins it at create
    /// time; the Rust port preserves it so the export JSON matches.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub knowledge_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_config: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nuclei: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_resolvers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probe_ports: Vec<i64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub deep: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_crawl: Option<bool>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub unlimited: bool,
    /// Skip the post-crawl nuclei pass for this scan. The crawl, its URLs,
    /// parameters and secrets are unaffected — only the vulnerability pass is.
    #[serde(default, skip_serializing_if = "is_false")]
    pub skip_nuclei: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub archived_bundles: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_external_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ignore_robots: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub fetch_external_scripts: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub auth_diff: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub verify_secrets: bool,
    /// Collect independent evidence (OpenAPI + targeted Wayback) after the
    /// crawl so the Evidence tab is populated without a manual click.
    #[serde(default, skip_serializing_if = "is_false")]
    pub collect_evidence: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub probe_websockets: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub brute: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub schedule_interval_min: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub webhook_url: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub schedule_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_auth: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub confirm_signals: bool,
    /// Stop the crawl after this many consecutive pages that added no new
    /// secrets, routes or parameters. 0 disables the gate.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub stall_pages: u32,
}

/// One SSE progress frame.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub pct: i64,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub done: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// One crawled URL.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UrlRow {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub status_code: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default)]
    pub kind: String,
    /// Kept for readers that already expect it; it is the union of the two
    /// columns below.
    #[serde(default)]
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub discovered_from: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub found_in: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub candidate_type: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub unverified: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub out_of_scope: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub r#type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ws_status: String,
}

/// One secret found in JS files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecretRow {
    pub r#type: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub context: String,
    #[serde(default)]
    pub source_url: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub line_number: u32,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub type_field: String,
    #[serde(
        default,
        skip_serializing_if = "is_zero_f64",
        serialize_with = "go_float"
    )]
    pub entropy: f64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub confidence: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ast_sink_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub enclosing_symbol_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub webpack_module_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token_meta_json: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy_status: String,
    /// `None` = never actively verified; `Some(false)` = checked and not
    /// confirmed (the detail says whether the provider refused it or the probe
    /// failed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<bool>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub occurrences: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub verify_detail: String,
    /// How many distinct scans hold this exact value — the cross-domain repeat
    /// signal for the unnamed entropy family. Ranking metadata only: typed
    /// detectors keep 0 and stored values are never touched.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub domain_count: u32,
    /// Opt-in LLM judge verdict (`credential` / `publishable` / `noise`),
    /// written by the judge pass only. Empty = never judged. A proposal,
    /// never a confirmation: `verified` stays the only confirmed-live signal.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub judge_verdict: String,
    /// The judge's one-line reason (and confidence), for audit on the row.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub judge_reason: String,
}

/// Serialize a float the way Go's `encoding/json` does: a whole value carries no
/// `.0` (`6`, not `6.0`), because the stored rows were written by Go and every
/// reader that diffs bytes sees the difference.
fn go_float<S: serde::Serializer>(value: &f64, serializer: S) -> Result<S::Ok, S::Error> {
    if value.fract() == 0.0 && value.abs() < 1e15 {
        serializer.serialize_i64(*value as i64)
    } else {
        serializer.serialize_f64(*value)
    }
}

fn is_zero_f64(value: &f64) -> bool {
    *value == 0.0
}

/// One enumerated candidate.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NameRow {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub sources: Vec<String>,
}

/// One live-check result.
///
/// The JSON tags follow `HostRow` in Go exactly, including the `omitempty` on
/// every field except `elapsed_ms` — a host row that has not been probed still
/// carries its zero elapsed time, because "we tried and it took 0 ms" is not the
/// same fact as "we never tried".
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostRow {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub code: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_valid: Option<bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    pub elapsed_ms: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub out_of_scope: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub r#type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_info: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cname: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub dns_records: std::collections::BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_ports: Vec<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub response_hash: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub content_length: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tech_hints: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ech_adserved: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub takeover_provider: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub takeover_claimable: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub takeover_vulnerable: bool,
}

/// One nuclei finding.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NucleiResultRow {
    pub template_id: String,
    #[serde(default, rename = "template")]
    pub template_name: String,
    #[serde(default)]
    pub r#type: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub matched_at: String,
    #[serde(default)]
    pub matcher_name: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub extractor_results: std::collections::BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub curl_command: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub severity: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reference: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

fn null_as_empty_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

/// An empty list serialises as null, matching a nil Go slice on a field without
/// `omitempty`.
fn empty_vec_as_null<S>(value: &Vec<String>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if value.is_empty() {
        serializer.serialize_none()
    } else {
        value.serialize(serializer)
    }
}

fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

/// What a nuclei pass found, as the scan row carries it.
///
/// `count` is findings and `matches` is raw matches behind them: one template firing on
/// fourteen paths of one host is one finding, fourteen matches. That distinction is why
/// the two numbers exist rather than one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NucleiSummary {
    pub count: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub matches: i64,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub severities: std::collections::BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub tags: std::collections::BTreeMap<String, i64>,
}

/// One page of a scan's URLs, with the total the filters matched.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UrlPage {
    pub items: Vec<UrlRow>,
    pub offset: i64,
    pub limit: i64,
    /// The paging unit: hosts when `group_by` is "host", otherwise URLs.
    pub total: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub total_urls: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group_by: String,
    /// Per-host URL totals for the hosts on this page (host paging only).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub host_totals: std::collections::BTreeMap<String, i64>,
    /// Hosts whose rows were cut by the per-host cap; the UI must say so
    /// instead of rendering a partial host as if it were complete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub truncated_hosts: Vec<String>,
}

/// The scan-open read: page-level data without the two big row tables.
///
/// This is what every scan open and every progress refresh loads. The Go reader
/// stopped carrying the `names`, `hosts`, `params` and `secrets` arrays here
/// (§3.106): on a 38k-name estate those two arrays were 7.5 MB of the payload,
/// and the rows reach the UI through their own endpoints when a tab opens.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanShell {
    pub id: String,
    pub domain: String,
    pub status: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(default)]
    pub options: Options,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stopped_stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<Event>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub progress_at: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub name_count: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub evidence_count: i64,
    pub secret_rollup: SecretValueRollup,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_excluded: Vec<String>,
    pub url_scope: UrlScopeStats,
    pub host_summary: HostSummary,
}

/// The count-level view of a scan's hosts.
///
/// This is what the scan-open shell and every progress refresh carry, instead of
/// the full host array (4.4 MB on the reference estate, with every host's TLS
/// info parsed). The Hosts tab fetches the rows when it opens.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSummary {
    pub total: i64,
    pub alive_total: i64,
    pub alive_in_scope: i64,
    pub alive_out_of_scope: i64,
    pub out_of_scope: i64,
    #[serde(default)]
    pub by_status: std::collections::BTreeMap<String, i64>,
}

/// The value-level view of a scan's secrets.
///
/// The rows are the evidence: one value found in six bundles is six rows. But
/// 22,000 rows is not a report. This is what a reader needs — how many distinct
/// values there are, how many are worth a look, and how the estate splits by
/// type and severity.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretValueRollup {
    /// Stored rows.
    pub rows: i64,
    /// Distinct (type, value) pairs.
    pub distinct_values: i64,
    /// Distinct values that are not noise: a typed provider finding whose policy
    /// verdict is neither public-by-design nor provably fake.
    pub signal_values: i64,
    /// Distinct values in the unnamed high-entropy family.
    pub noise_values: i64,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub by_type: std::collections::BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub by_severity: std::collections::BTreeMap<String, i64>,
    /// Rows whose policy status is a verdict, not the ingest default.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub policy_known: i64,
    /// How many places the values were seen: the sum of the occurrence counts
    /// over rows that have a source URL.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub places: i64,
}

/// One extracted parameter from JS analysis.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParamRow {
    #[serde(default)]
    pub scan_id: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub param_name: String,
    #[serde(default)]
    pub source_url: String,
    /// query | body_json | graphql | path
    #[serde(default)]
    pub param_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub http_method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body_shape: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_type: String,
    /// True when extraction tied the name to a request target. An unbound row
    /// is a name seen in the bundle, kept as evidence.
    #[serde(default, skip_serializing_if = "is_false")]
    pub bound: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value_kind: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub occurrences: u32,
    /// Read-side rendering; never stored.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub skeleton: String,
}

/// One signals finding as stored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingRow {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub score: i64,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub param: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub detail: String,
}

/// The API-facing scan record. The row arrays and nested summaries arrive with
/// the read path; this type carries what the write path fills.
///
/// `status` is a `String`, not the [`Status`] enum: the Go store reads the
/// column straight into a string type, so an unrecognised value written by an
/// older or newer build survives a read instead of being coerced.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scan {
    pub id: String,
    pub domain: String,
    pub status: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(default)]
    pub options: Options,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stopped_stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<Event>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub progress_at: String,
}

/// Crawled URLs after out-of-scope removal.
///
/// `route_candidates` counts *endpoints* (distinct paths), `route_candidate_rows`
/// counts the rows behind them — the same path read out of three bundles is one
/// endpoint and three rows, and both numbers are worth showing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlScopeStats {
    pub excluded_count: i64,
    pub total: i64,
    pub in_scope: i64,
    pub js_in_scope: i64,
    pub route_candidates: i64,
    pub route_candidate_rows: i64,
}

/// A compact history row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanListItem {
    pub id: String,
    pub domain: String,
    pub status: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    pub name_count: i64,
    pub alive_count: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub schedule_interval_min: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub schedule_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<Event>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub progress_at: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_omitted_live_key_deserialises_true() {
        let omitted: Options =
            serde_json::from_value(serde_json::json!({"domain": "a.test"})).expect("options");
        assert!(omitted.live, "an absent key is the dashboard default");

        let explicit: Options =
            serde_json::from_value(serde_json::json!({"domain": "a.test", "live": false}))
                .expect("options");
        assert!(!explicit.live, "an explicit false stays enum-only");
    }
}
