//! Compiled knowledge: the runtime never contains the corpus.
//!
//! The build (`research/tools/knowledge/build.py`) turns Markdown into
//! `data/knowledge/<pack>/catalog.json` and a manifest. This module loads the netvapt pack,
//! answers "which rows apply / which are runnable", and exposes coverage and gaps.
//! A row is a hypothesis; only `runnable` rows may be executed.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use jsscan_store::engagements::Hypothesis;
use jsscan_store::Store;

use crate::vapt_assistant::ServiceEvidence;
use crate::{Request, Response};

const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
pub struct Tool {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub script: String,
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub payload: String,
}

#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
pub struct Profile {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub ports: Vec<i32>,
    #[serde(default)]
    pub external_only: bool,
    #[serde(default)]
    pub full_ports: bool,
    #[serde(default)]
    pub top_ports: bool,
    #[serde(default)]
    pub advanced: bool,
    /// Sweep every UDP port and confirm candidates with payloads. Deliberately
    /// opt-in: a firewalled host makes a wide sweep slow and mostly noise.
    #[serde(default)]
    pub udp_wide: bool,
}

#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
pub struct Method {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub methodology: String,
    #[serde(default)]
    pub question: String,
    #[serde(default)]
    pub scenario_tags: String,
    #[serde(default, rename = "box")]
    pub boxed: String,
    #[serde(default)]
    pub sources: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct VersionRange {
    #[serde(default)]
    pub min: String,
    #[serde(default)]
    pub max: String,
    #[serde(default)]
    pub fixed: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MatchRule {
    #[serde(default)]
    pub product_contains: Vec<String>,
    #[serde(default)]
    pub version: VersionRange,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Row {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub legacy_id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub pack: String,
    #[serde(default)]
    pub port: i32,
    #[serde(default)]
    pub ports: Vec<i32>,
    #[serde(default)]
    pub proto: String,
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub products: Vec<String>,
    #[serde(default)]
    pub versions: Vec<String>,
    #[serde(default)]
    pub cpes: Vec<String>,
    #[serde(default)]
    pub states: Vec<String>,
    #[serde(default)]
    pub claim: String,
    #[serde(default)]
    pub check: String,
    #[serde(default)]
    pub signal: String,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub source_url: String,
    #[serde(default)]
    pub source_retrieved_at: String,
    #[serde(default)]
    pub safety: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub reviewed_at: String,
    #[serde(default)]
    pub gain: String,
    #[serde(default)]
    pub requires: String,
    #[serde(default)]
    pub produces: String,
    #[serde(default)]
    pub unlocks: String,
    #[serde(default)]
    pub reliability: String,
    #[serde(default)]
    pub cost: String,
    #[serde(default)]
    pub interpreter: String,
    #[serde(default)]
    pub tools: Vec<Tool>,
    #[serde(default)]
    pub rollback: String,
    #[serde(default, rename = "match")]
    pub match_rule: Option<MatchRule>,
    #[serde(default)]
    pub cve: String,
    #[serde(default)]
    pub cpe: String,
    #[serde(default)]
    pub affected: String,
    #[serde(default)]
    pub exploit: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub outcome: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub row_hash: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Catalog {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub pack: String,
    #[serde(default)]
    pub knowledge_version: String,
    #[serde(default)]
    pub built_at: String,
    #[serde(default)]
    pub source_digest: String,
    #[serde(default)]
    pub tool_kinds: Vec<String>,
    #[serde(default)]
    pub interpreters: Vec<String>,
    #[serde(default)]
    pub default_ports: Vec<i32>,
    #[serde(default)]
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub methods: Vec<Method>,
    #[serde(default)]
    pub rows: Vec<Row>,
}

#[derive(Debug, Default, Deserialize)]
struct Manifest {
    #[serde(default)]
    packs: HashMap<String, PackInfo>,
}

#[derive(Debug, Default, Deserialize)]
struct PackInfo {
    #[serde(default)]
    sha256: String,
}

fn knowledge_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("JSSCAN_KNOWLEDGE_DIR") {
        return PathBuf::from(dir);
    }
    // The server runs from the repo root; `cargo test` runs from the crate directory.
    let local = PathBuf::from("data/knowledge");
    if local.join("netvapt").join("catalog.json").exists() {
        return local;
    }
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/knowledge");
    if manifest.join("netvapt").join("catalog.json").exists() {
        return manifest;
    }
    local
}

pub fn catalog_path() -> PathBuf {
    knowledge_dir().join("netvapt").join("catalog.json")
}

pub fn manifest_path() -> PathBuf {
    knowledge_dir().join("manifest.json")
}

/// The netvapt pack, loaded once. An unreadable or invalid artifact yields an empty
/// catalog (the generic fallback still covers every port) and is reported by `health`.
pub fn load() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| match load_from(&catalog_path()) {
        Ok(catalog) => catalog,
        Err(error) => {
            eprintln!(
                "knowledge catalog {}: {error}; generic checks only",
                catalog_path().display()
            );
            Catalog::default()
        }
    })
}

pub fn load_from(path: &Path) -> Result<Catalog, String> {
    let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    let catalog: Catalog = serde_json::from_str(&text).map_err(|error| error.to_string())?;
    if catalog.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "schema {} is not {SCHEMA_VERSION}",
            catalog.schema_version
        ));
    }
    if catalog.pack != "netvapt" {
        return Err(format!("pack {:?} is not netvapt", catalog.pack));
    }
    Ok(catalog)
}

fn sha256_file(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Some(format!("{:x}", hasher.finalize()))
}

fn counts(rows: &[Row]) -> Value {
    let mut by_status: BTreeMap<&str, usize> = BTreeMap::new();
    let mut safe = 0;
    let mut runnable_count = 0;
    let mut state_changing = 0;
    for row in rows {
        *by_status.entry(row.status.as_str()).or_default() += 1;
        if row.safety == "passive" || row.safety == "safe" {
            safe += 1;
        }
        if row.safety == "state_changing" {
            state_changing += 1;
        }
        if runnable(row) {
            runnable_count += 1;
        }
    }
    json!({
        "rows": rows.len(),
        "safe": safe,
        "runnable": runnable_count,
        "state_changing": state_changing,
        "implemented": by_status.get("implemented").copied().unwrap_or(0),
        "queued": by_status.get("queued").copied().unwrap_or(0),
        "manual": by_status.get("manual").copied().unwrap_or(0),
        "out_of_scope": by_status.get("out_of_scope").copied().unwrap_or(0),
        "retired": by_status.get("retired").copied().unwrap_or(0),
    })
}

/// Health view for the runtime catalog: path, validity, version and hash agreement.
pub fn health() -> Value {
    let path = catalog_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            return json!({
                "path": path,
                "present": false,
                "valid": false,
                "error": error.to_string(),
                "rows": 0,
            });
        }
    };
    match serde_json::from_str::<Catalog>(&text) {
        Ok(catalog) if catalog.schema_version == SCHEMA_VERSION => {
            let manifest = std::fs::read_to_string(manifest_path())
                .ok()
                .and_then(|raw| serde_json::from_str::<Manifest>(&raw).ok());
            let expected = manifest
                .as_ref()
                .and_then(|m| m.packs.get("netvapt"))
                .map(|pack| pack.sha256.clone())
                .unwrap_or_default();
            let actual = sha256_file(&path).unwrap_or_default();
            let hash_ok = !expected.is_empty() && expected == actual;
            json!({
                "path": path,
                "present": true,
                "valid": true,
                "schema_version": catalog.schema_version,
                "knowledge_version": catalog.knowledge_version,
                "built_at": catalog.built_at,
                "source_digest": catalog.source_digest,
                "sha256": actual,
                "hash_ok": hash_ok,
                "counts": counts(&catalog.rows),
                "profiles": catalog.profiles.len(),
                "methods": catalog.methods.len(),
                "unknown_tool_kind": unknown_tool_kind(&catalog),
                "unknown_interpreter": unknown_interpreter(&catalog),
                "duplicate_id": duplicate_id(&catalog),
            })
        }
        Ok(catalog) => json!({
            "path": path,
            "present": true,
            "valid": false,
            "error": format!("schema {} is not {SCHEMA_VERSION}", catalog.schema_version),
            "rows": 0,
        }),
        Err(error) => json!({
            "path": path,
            "present": true,
            "valid": false,
            "error": error.to_string(),
            "rows": 0,
        }),
    }
}

fn unknown_tool_kind(catalog: &Catalog) -> Option<&str> {
    catalog
        .rows
        .iter()
        .flat_map(|row| &row.tools)
        .map(|tool| tool.kind.as_str())
        .find(|kind| !catalog.tool_kinds.iter().any(|known| known == kind))
}

fn unknown_interpreter(catalog: &Catalog) -> Option<&str> {
    catalog
        .rows
        .iter()
        .map(|row| row.interpreter.as_str())
        .filter(|name| !name.is_empty())
        .find(|name| !catalog.interpreters.iter().any(|known| known == name))
}

fn duplicate_id(catalog: &Catalog) -> Option<&str> {
    let mut seen = std::collections::HashSet::new();
    catalog
        .rows
        .iter()
        .map(|row| row.id.as_str())
        .find(|id| !seen.insert(*id))
}

/// The single safety rule: implemented + passive/safe + reviewed + a fully implemented
/// tool/interpreter chain. `state_changing` is never runnable, whatever its status says.
pub fn runnable(row: &Row) -> bool {
    if row.status != "implemented" || row.reviewed_at.is_empty() {
        return false;
    }
    if row.safety == "state_changing" || !matches!(row.safety.as_str(), "passive" | "safe") {
        return false;
    }
    if row.safety == "safe" {
        if row.tools.is_empty() {
            return false;
        }
        let catalog = load();
        if row
            .tools
            .iter()
            .any(|tool| !catalog.tool_kinds.iter().any(|known| known == &tool.kind))
        {
            return false;
        }
    }
    if row.interpreter.is_empty() {
        return true;
    }
    load()
        .interpreters
        .iter()
        .any(|known| known == &row.interpreter)
}

/// What the UI/queue may offer: `safe`, `version`, `passive`, `manual`, `queued`,
/// `out_of_scope`, `state_changing`, `retired`.
pub fn check_class(row: &Row) -> &'static str {
    if row.status == "retired" {
        return "retired";
    }
    if row.status == "out_of_scope" {
        return "out_of_scope";
    }
    if row.status == "queued" {
        return "queued";
    }
    if row.safety == "state_changing" {
        return "state_changing";
    }
    if row.kind == "lead" && row.status == "implemented" {
        return "version";
    }
    if runnable(row) {
        return "safe";
    }
    if row.safety == "passive" && row.status == "implemented" {
        return "passive";
    }
    "manual"
}

/// Match a catalog row against one observed service, preserving the old rule semantics.
pub(crate) fn matches(row: &Row, service: &ServiceEvidence, names: &[String]) -> bool {
    if !row.ports.is_empty() && !row.ports.contains(&service.port) {
        return false;
    }
    if !row.states.is_empty() {
        let state = service.state.to_ascii_lowercase();
        if !row.states.iter().any(|wanted| wanted == &state) {
            return false;
        }
    }
    if !row.products.is_empty() {
        let product = service.product.to_ascii_lowercase();
        if !row.products.iter().any(|wanted| product.contains(wanted)) {
            return false;
        }
    }
    if !row.versions.is_empty() {
        let version = service.version.to_ascii_lowercase();
        if !row.versions.iter().any(|wanted| version.contains(wanted)) {
            return false;
        }
    }
    if !row.cpes.is_empty() {
        let cpes: Vec<String> = service
            .cpe
            .iter()
            .map(|cpe| cpe.to_ascii_lowercase())
            .collect();
        if !row
            .cpes
            .iter()
            .any(|wanted| cpes.iter().any(|cpe| cpe.contains(wanted)))
        {
            return false;
        }
    }
    if row.services.is_empty() {
        return true;
    }
    row.services.iter().any(|alias| {
        names.iter().any(|name| {
            name == alias
                || name.ends_with(&format!("/{alias}"))
                || name.starts_with(&format!("{alias}/"))
        })
    })
}

fn parse_version(token: &str) -> Option<((u32, u32, u32), String)> {
    let cleaned: String = token
        .chars()
        .filter(|ch| ch.is_ascii_digit() || *ch == '.' || *ch == 'p')
        .collect();
    if !cleaned.chars().next()?.is_ascii_digit() || !cleaned.contains('.') {
        return None;
    }
    let mut parts = cleaned.split('p');
    let numeric = parts.next()?;
    let patch_from_p = parts.next().and_then(|value| value.parse::<u32>().ok());
    let mut numbers = numeric.split('.');
    let major = numbers.next()?.parse::<u32>().ok()?;
    let minor = numbers.next()?.parse::<u32>().ok()?;
    let patch = numbers
        .next()
        .and_then(|value| value.parse::<u32>().ok())
        .or(patch_from_p)
        .unwrap_or(0);
    Some(((major, minor, patch), cleaned))
}

pub fn label_version(label: &str) -> Option<((u32, u32, u32), String)> {
    label.split_whitespace().find_map(parse_version)
}

fn in_range(version: (u32, u32, u32), min: &str, max: &str) -> bool {
    if let Some(lower) = parse_version(min).map(|(value, _)| value) {
        if version < lower {
            return false;
        }
    }
    if let Some(upper) = parse_version(max).map(|(value, _)| value) {
        if version > upper {
            return false;
        }
    }
    true
}

/// Data-driven version→CVE lead. The Rust tree contains no CVE ranges.
pub fn match_lead(label: &str) -> Option<&'static Row> {
    let (version, _) = label_version(label)?;
    let lower = label.to_ascii_lowercase();
    load().rows.iter().find(|row| {
        if row.kind != "lead" || row.status != "implemented" {
            return false;
        }
        let Some(rule) = row.match_rule.as_ref() else {
            return false;
        };
        if !rule
            .product_contains
            .iter()
            .all(|product| lower.contains(&product.to_ascii_lowercase()))
        {
            return false;
        }
        in_range(version, &rule.version.min, &rule.version.max)
    })
}

pub fn profiles() -> &'static [Profile] {
    &load().profiles
}

pub fn profile(id: &str) -> Option<&'static Profile> {
    load().profiles.iter().find(|profile| profile.id == id)
}

pub fn default_ports() -> Vec<i32> {
    load().default_ports.clone()
}

#[derive(Default, Clone)]
struct PortStats {
    rows: usize,
    safe: usize,
    runnable: usize,
    queued: usize,
    manual: usize,
    out_of_scope: usize,
    retired: usize,
    ran: usize,
    negative: usize,
    confirmed: usize,
    inconclusive: usize,
}

impl PortStats {
    fn add(&mut self, row: &Row) {
        self.rows += 1;
        match row.status.as_str() {
            "queued" => self.queued += 1,
            "manual" => self.manual += 1,
            "out_of_scope" => self.out_of_scope += 1,
            "retired" => self.retired += 1,
            _ => {}
        }
        if row.safety == "passive" || row.safety == "safe" {
            self.safe += 1;
        }
        if runnable(row) {
            self.runnable += 1;
        }
    }

    fn view(&self, port: i32, service: &str) -> Value {
        json!({
            "port": port,
            "service": service,
            "rows": self.rows,
            "safe": self.safe,
            "runnable": self.runnable,
            "ran": self.ran,
            "negative": self.negative,
            "confirmed": self.confirmed,
            "inconclusive": self.inconclusive,
            "queued": self.queued,
            "manual": self.manual,
            "out_of_scope": self.out_of_scope,
            "retired": self.retired,
        })
    }
}

fn verdict(check: &jsscan_store::engagements::EngagementCheck) -> &'static str {
    let Ok(value) = serde_json::from_str::<Value>(&check.parsed) else {
        return "inconclusive";
    };
    match value["verdict"].as_str().unwrap_or("") {
        "confirmed" => "confirmed",
        "negative" => "negative",
        _ => "inconclusive",
    }
}

/// Per-port coverage for an engagement, plus the totals the operator asks for.
pub fn coverage(store: &Store, engagement_id: &str) -> Value {
    let catalog = load();
    let hypotheses = store.hypotheses(engagement_id).unwrap_or_default();
    let checks = store
        .engagement_checks(engagement_id, 200)
        .unwrap_or_default();

    let mut by_port: BTreeMap<i32, PortStats> = BTreeMap::new();
    let mut services: HashMap<i32, String> = HashMap::new();
    for row in &catalog.rows {
        if row.port <= 0 {
            continue;
        }
        by_port.entry(row.port).or_default().add(row);
        if !row.service.is_empty() {
            services
                .entry(row.port)
                .or_insert_with(|| row.service.clone());
        }
    }

    let hypothesis_by_id: HashMap<&str, &Hypothesis> = hypotheses
        .iter()
        .map(|row| (row.id.as_str(), row))
        .collect();

    let mut ran = 0usize;
    let mut negative = 0usize;
    let mut confirmed = 0usize;
    let mut inconclusive = 0usize;
    let mut counted: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for hypothesis in &hypotheses {
        if hypothesis.check_status == "none" {
            continue;
        }
        let port = hypothesis.port as i32;
        if counted.insert(hypothesis.id.as_str()) {
            ran += 1;
            by_port.entry(port).or_default().ran += 1;
        }
    }
    for check in &checks {
        let Some(hypothesis) = hypothesis_by_id.get(check.hypothesis_id.as_str()) else {
            continue;
        };
        let port = hypothesis.port as i32;
        match verdict(check) {
            "confirmed" => {
                confirmed += 1;
                by_port.entry(port).or_default().confirmed += 1;
            }
            "negative" => {
                negative += 1;
                by_port.entry(port).or_default().negative += 1;
            }
            _ => {
                inconclusive += 1;
                by_port.entry(port).or_default().inconclusive += 1;
            }
        }
    }

    let ports: Vec<Value> = by_port
        .iter()
        .map(|(port, stats)| {
            stats.view(*port, services.get(port).map(String::as_str).unwrap_or(""))
        })
        .collect();
    let mut totals = counts(&catalog.rows);
    totals["ran"] = json!(ran);
    totals["negative"] = json!(negative);
    totals["confirmed"] = json!(confirmed);
    totals["inconclusive"] = json!(inconclusive);
    totals["unpinned"] = json!(hypotheses
        .iter()
        .filter(|row| row.check_id.is_empty())
        .count());

    json!({
        "knowledge_version": catalog.knowledge_version,
        "built_at": catalog.built_at,
        "totals": totals,
        "by_port": ports,
        "gaps": gaps(store, engagement_id, 20),
    })
}

fn gain_rank(gain: &str) -> u8 {
    match gain {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    }
}

fn status_rank(status: &str) -> u8 {
    match status {
        "implemented" => 0,
        "queued" => 1,
        "manual" => 2,
        "out_of_scope" => 3,
        _ => 4,
    }
}

/// Observed ports with no runnable row, and the best rows that could close the gap.
pub fn gaps(store: &Store, engagement_id: &str, limit: usize) -> Value {
    let catalog = load();
    let mut observed: BTreeMap<i32, String> = BTreeMap::new();
    for run in store
        .net_runs_for_engagement(engagement_id)
        .unwrap_or_default()
    {
        for port in store.net_ports(&run.id).unwrap_or_default() {
            if port.state == "open" {
                observed
                    .entry(port.port as i32)
                    .or_insert_with(|| port.service.clone());
            }
        }
    }
    let mut gaps = Vec::new();
    for (port, service) in observed {
        let has_runnable = catalog
            .rows
            .iter()
            .any(|row| row.port == port && runnable(row));
        if has_runnable {
            continue;
        }
        let mut candidates: Vec<&Row> = catalog
            .rows
            .iter()
            .filter(|row| row.port == port && row.status != "retired")
            .collect();
        candidates.sort_by_key(|row| {
            (
                gain_rank(&row.gain),
                status_rank(&row.status),
                row.id.clone(),
            )
        });
        let reason = if candidates.is_empty() {
            "no_hypothesis"
        } else if service.is_empty() || service == "unknown" {
            "unknown_banner"
        } else {
            "no_implemented_check"
        };
        let candidates: Vec<Value> = candidates
            .into_iter()
            .take(3)
            .map(|row| {
                json!({
                    "id": row.id,
                    "claim": row.claim,
                    "gain": row.gain,
                    "status": row.status,
                    "safety": row.safety,
                    "severity": row.severity,
                })
            })
            .collect();
        gaps.push(json!({
            "port": port,
            "service": service,
            "reason": reason,
            "candidates": candidates,
        }));
        if gaps.len() >= limit {
            break;
        }
    }
    Value::Array(gaps)
}

pub fn methods_response() -> Response {
    Response::json(200, json!({ "methods": load().methods }))
}

fn query_param<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn engagement_param(request: &Request) -> Result<String, Response> {
    query_param(request, "engagement_id")
        .or_else(|| query_param(request, "id"))
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| Response::json(400, json!({ "error": "engagement_id is required" })))
}

/// `GET /api/m/netvapt/knowledge/coverage?engagement_id=…`
pub fn coverage_response(store: Option<&Store>, request: &Request) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let id = match engagement_param(request) {
        Ok(id) => id,
        Err(response) => return response,
    };
    Response::json(200, coverage(store, &id))
}

/// `GET /api/m/netvapt/knowledge/gaps?engagement_id=…&limit=…`
pub fn gaps_response(store: Option<&Store>, request: &Request) -> Response {
    let Some(store) = store else {
        return Response::json(500, json!({ "error": "no store configured" }));
    };
    let id = match engagement_param(request) {
        Ok(id) => id,
        Err(response) => return response,
    };
    let limit = query_param(request, "limit")
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0 && *value <= 100)
        .unwrap_or(20);
    Response::json(200, json!({ "gaps": gaps(store, &id, limit) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shipped() -> Catalog {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/knowledge/netvapt/catalog.json");
        load_from(&path).expect("shipped netvapt catalog")
    }

    #[test]
    fn the_shipped_catalog_parses() {
        let catalog = shipped();
        assert!(catalog.rows.len() > 1000);
        assert!(!catalog.knowledge_version.is_empty());
        assert!(catalog.profiles.len() >= 9);
        assert!(catalog.methods.len() >= 100);
    }

    #[test]
    fn every_runnable_row_uses_implemented_capabilities() {
        let catalog = shipped();
        for row in catalog.rows.iter().filter(|row| runnable(row)) {
            assert!(row.status == "implemented");
            assert!(matches!(row.safety.as_str(), "passive" | "safe"));
            assert!(!row.reviewed_at.is_empty());
            for tool in &row.tools {
                assert!(catalog.tool_kinds.iter().any(|kind| kind == &tool.kind));
            }
        }
    }

    #[test]
    fn state_changing_and_unreviewed_rows_are_never_runnable() {
        let catalog = shipped();
        for row in &catalog.rows {
            if row.safety == "state_changing" || row.reviewed_at.is_empty() {
                assert!(!runnable(row), "{} must not be runnable", row.id);
            }
        }
    }

    #[test]
    fn lead_matching_is_data_driven() {
        let row = match_lead("OpenSSH 8.9p1 Ubuntu 3ubuntu0.1").expect("regreSSHion lead");
        assert_eq!(row.cve, "CVE-2024-6387");
        assert!(match_lead("OpenSSH 9.8p1 Ubuntu 3ubuntu1").is_none());
        let nginx = match_lead("nginx 1.20.0").expect("nginx lead");
        assert_eq!(nginx.cve, "CVE-2021-23017");
        assert!(match_lead("nginx 1.24.0").is_none());
    }
}
