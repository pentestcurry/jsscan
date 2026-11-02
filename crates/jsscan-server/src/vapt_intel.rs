//! Keyed, on-demand vulnerability intel.
//!
//! This is a lookup, not a crawler: the caller supplies a CPE 2.3 name or a
//! CVE id, the server constructs the NVD/KEV/EPSS URL, and nothing else is
//! fetched. Results are leads with their source and fetch time; they never
//! create, change or confirm a hypothesis.
//!
//! Caches are process-local and TTL-bounded. A restart loses them, which is
//! deliberate: the response always carries `fetched_at`, so the operator can
//! tell a fresh answer from a cached one.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use jsscan_core::timeutil::now_rfc3339_nano;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{Request, Response};

const USER_AGENT: &str = "jsscan-intel/0.1";
const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_URL: &str = "https://api.first.org/data/v1/epss";
const NVD_TTL: Duration = Duration::from_secs(6 * 60 * 60);
const KEV_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const EPSS_TTL: Duration = Duration::from_secs(12 * 60 * 60);
const MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_CVES: usize = 20;

#[derive(Clone, Serialize, Deserialize)]
struct Cve {
    id: String,
    cvss: Option<f64>,
    severity: String,
    description: String,
    published: String,
}

#[derive(Clone)]
struct Provenance {
    source: &'static str,
    url: String,
    fetched_at: String,
    cached: bool,
}

#[derive(Clone)]
struct Cached {
    value: Value,
    fetched_at: String,
    expires: Instant,
}

static CACHE: OnceLock<Mutex<HashMap<String, Cached>>> = OnceLock::new();

fn cache() -> &'static Mutex<HashMap<String, Cached>> {
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_get(key: &str) -> Option<Cached> {
    let mut entries = cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match entries.get(key) {
        Some(entry) if entry.expires > Instant::now() => Some(entry.clone()),
        Some(_) => {
            entries.remove(key);
            None
        }
        None => None,
    }
}

fn cache_put(key: &str, value: Value, ttl: Duration, fetched_at: &str) -> Cached {
    let entry = Cached {
        value,
        fetched_at: fetched_at.to_string(),
        expires: Instant::now() + ttl,
    };
    cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(key.to_string(), entry.clone());
    entry
}

enum Key {
    Cve(String),
    Cpe(String),
}

fn normalize_key(raw: &str) -> Result<Key, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("key is required (cpe:2.3:... or CVE-YYYY-NNNN)".to_string());
    }
    if raw.len() > 512
        || raw
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err("key contains whitespace/control characters or is too long".to_string());
    }
    let upper = raw.to_ascii_uppercase();
    if is_cve(&upper) {
        return Ok(Key::Cve(upper));
    }
    if raw.starts_with("cpe:2.3:") {
        return Ok(Key::Cpe(raw.to_string()));
    }
    Err("key must be a CPE 2.3 name or a CVE id".to_string())
}

fn is_cve(value: &str) -> bool {
    let mut parts = value.split('-');
    matches!(parts.next(), Some("CVE"))
        && parts.next().is_some_and(|year| {
            year.len() == 4 && year.chars().all(|character| character.is_ascii_digit())
        })
        && parts.next().is_some_and(|number| {
            number.len() >= 4 && number.chars().all(|character| character.is_ascii_digit())
        })
        && parts.next().is_none()
}

pub fn lookup(request: &Request) -> Response {
    let raw = request
        .query
        .iter()
        .find_map(|(name, value)| {
            matches!(name.as_str(), "key" | "cpe" | "cve").then_some(value.as_str())
        })
        .unwrap_or("");
    match normalize_key(raw) {
        Ok(Key::Cve(cve)) => enrich("cve", &cve, format!("nvd:cve:{cve}"), nvd_cve_url(&cve)),
        Ok(Key::Cpe(cpe)) => enrich(
            "cpe",
            &cpe,
            format!("nvd:cpe:{cpe}"),
            nvd_cpe_url(&cpe),
        ),
        Err(error) => Response::json(400, json!({ "error": error })),
    }
}

fn enrich(kind: &str, key: &str, cache_key: String, nvd_url: String) -> Response {
    let (cves, nvd) = match cache_get(&cache_key) {
        Some(entry) => (
            serde_json::from_value::<Vec<Cve>>(entry.value).unwrap_or_default(),
            Provenance {
                source: "nvd",
                url: nvd_url,
                fetched_at: entry.fetched_at,
                cached: true,
            },
        ),
        None => {
            let fetched_at = now_rfc3339_nano();
            let cves = match fetch_nvd(&nvd_url) {
                Ok(cves) => cves,
                Err(error) => {
                    return Response::json(
                        502,
                        json!({
                            "key": key,
                            "kind": kind,
                            "error": error,
                            "notes": ["No hypothesis was changed."],
                        }),
                    )
                }
            };
            let value = serde_json::to_value(&cves).unwrap_or_else(|_| Value::Array(Vec::new()));
            let entry = cache_put(&cache_key, value, NVD_TTL, &fetched_at);
            (
                cves,
                Provenance {
                    source: "nvd",
                    url: nvd_url,
                    fetched_at: entry.fetched_at,
                    cached: false,
                },
            )
        }
    };

    let mut provenance = vec![nvd];
    let mut notes = vec![
        "Leads only: this lookup does not change or confirm a hypothesis.".to_string(),
        "KEV and EPSS are point-in-time sources; re-run before relying on them.".to_string(),
    ];
    let mut kev = HashSet::new();
    match kev_set() {
        Ok((set, source)) => {
            kev = set;
            provenance.push(source);
        }
        Err(error) => notes.push(format!("KEV unavailable: {error}")),
    }
    let ids: Vec<String> = cves.iter().map(|cve| cve.id.clone()).collect();
    let mut epss = HashMap::new();
    if !ids.is_empty() {
        match epss_map(&ids) {
            Ok((scores, source)) => {
                epss = scores;
                provenance.push(source);
            }
            Err(error) => notes.push(format!("EPSS unavailable: {error}")),
        }
    }
    let rows: Vec<Value> = cves
        .iter()
        .map(|cve| {
            json!({
                "id": cve.id,
                "cvss": cve.cvss,
                "severity": cve.severity,
                "description": cve.description,
                "published": cve.published,
                "kev": kev.contains(&cve.id),
                "epss": epss.get(&cve.id),
            })
        })
        .collect();
    if rows.is_empty() {
        notes.push("The source returned no CVEs for this key.".to_string());
    }
    Response::json(
        200,
        json!({
            "key": key,
            "kind": kind,
            "cves": rows,
            "provenance": provenance.iter().map(provenance_json).collect::<Vec<Value>>(),
            "notes": notes,
        }),
    )
}

fn provenance_json(entry: &Provenance) -> Value {
    json!({
        "source": entry.source,
        "url": entry.url,
        "fetched_at": entry.fetched_at,
        "cached": entry.cached,
    })
}

fn nvd_cpe_url(cpe: &str) -> String {
    format!(
        "{NVD_URL}?cpeName={}&resultsPerPage={MAX_CVES}",
        encode(cpe)
    )
}

fn nvd_cve_url(cve: &str) -> String {
    format!("{NVD_URL}?cveId={}", encode(cve))
}

fn kev_set() -> Result<(HashSet<String>, Provenance), String> {
    let cache_key = "kev:known-exploited";
    if let Some(entry) = cache_get(cache_key) {
        let values: Vec<String> = serde_json::from_value(entry.value).unwrap_or_default();
        return Ok((
            values.into_iter().collect(),
            Provenance {
                source: "kev",
                url: KEV_URL.to_string(),
                fetched_at: entry.fetched_at,
                cached: true,
            },
        ));
    }
    let fetched_at = now_rfc3339_nano();
    let text = fetch(KEV_URL, MAX_BODY)?;
    let root: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
    let values = parse_kev(&root);
    let entry = cache_put(
        cache_key,
        serde_json::to_value(&values).unwrap_or_else(|_| Value::Array(Vec::new())),
        KEV_TTL,
        &fetched_at,
    );
    Ok((
        values.into_iter().collect(),
        Provenance {
            source: "kev",
            url: KEV_URL.to_string(),
            fetched_at: entry.fetched_at,
            cached: false,
        },
    ))
}

fn epss_map(ids: &[String]) -> Result<(HashMap<String, f64>, Provenance), String> {
    let mut unique: Vec<String> = ids.to_vec();
    unique.sort();
    unique.dedup();
    unique.truncate(100);
    let cache_key = format!("epss:{}", unique.join(","));
    let url = format!(
        "{EPSS_URL}?cve={}&limit=100",
        unique
            .iter()
            .map(|id| encode(id))
            .collect::<Vec<String>>()
            .join(",")
    );
    if let Some(entry) = cache_get(&cache_key) {
        let scores: HashMap<String, f64> =
            serde_json::from_value(entry.value).unwrap_or_default();
        return Ok((
            scores,
            Provenance {
                source: "epss",
                url,
                fetched_at: entry.fetched_at,
                cached: true,
            },
        ));
    }
    let fetched_at = now_rfc3339_nano();
    let text = fetch(&url, MAX_BODY)?;
    let root: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
    let scores = parse_epss(&root);
    let entry = cache_put(
        &cache_key,
        serde_json::to_value(&scores).unwrap_or_else(|_| json!({})),
        EPSS_TTL,
        &fetched_at,
    );
    Ok((
        scores,
        Provenance {
            source: "epss",
            url,
            fetched_at: entry.fetched_at,
            cached: false,
        },
    ))
}

fn fetch_nvd(url: &str) -> Result<Vec<Cve>, String> {
    let text = fetch(url, MAX_BODY)?;
    let root: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
    Ok(parse_nvd(&root))
}

fn fetch(url: &str, limit: usize) -> Result<String, String> {
    let mut session = jsscan_crawl::Session::new();
    let profile = jsscan_net::client::profile(jsscan_net::client::Stage::Evidence, 1);
    let fetched = session
        .fetch(url, &profile, USER_AGENT)
        .map_err(|error| error.to_string())?;
    if fetched.status != 200 {
        return Err(format!("{url}: HTTP {}", fetched.status));
    }
    if fetched.body.len() > limit {
        return Err(format!("{url}: response exceeded {limit} bytes"));
    }
    Ok(String::from_utf8_lossy(&fetched.body).into_owned())
}

fn parse_nvd(root: &Value) -> Vec<Cve> {
    let mut cves = Vec::new();
    for row in root["vulnerabilities"].as_array().into_iter().flatten() {
        let cve = &row["cve"];
        let Some(id) = cve["id"].as_str() else {
            continue;
        };
        if !id.starts_with("CVE-") {
            continue;
        }
        let description = cve["descriptions"]
            .as_array()
            .and_then(|rows| {
                rows.iter()
                    .find(|row| row["lang"].as_str() == Some("en"))
            })
            .and_then(|row| row["value"].as_str())
            .unwrap_or("")
            .to_string();
        let mut cvss = None;
        let mut severity = String::new();
        for metric in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
            let Some(rows) = cve["metrics"][metric].as_array() else {
                continue;
            };
            let Some(row) = rows.first() else {
                continue;
            };
            cvss = row["cvssData"]["baseScore"].as_f64();
            severity = row["cvssData"]["baseSeverity"]
                .as_str()
                .or_else(|| row["baseSeverity"].as_str())
                .unwrap_or("")
                .to_string();
            if cvss.is_some() {
                break;
            }
        }
        if severity.is_empty() {
            severity = severity_for(cvss);
        }
        cves.push(Cve {
            id: id.to_string(),
            cvss,
            severity,
            description,
            published: cve["published"].as_str().unwrap_or("").to_string(),
        });
        if cves.len() >= MAX_CVES {
            break;
        }
    }
    cves
}

fn severity_for(cvss: Option<f64>) -> String {
    match cvss {
        Some(score) if score >= 9.0 => "critical",
        Some(score) if score >= 7.0 => "high",
        Some(score) if score >= 4.0 => "medium",
        Some(score) if score > 0.0 => "low",
        Some(_) => "none",
        None => "unknown",
    }
    .to_string()
}

fn parse_kev(root: &Value) -> Vec<String> {
    root["vulnerabilities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["cveID"].as_str().map(str::to_string))
        .collect()
}

fn parse_epss(root: &Value) -> HashMap<String, f64> {
    let mut scores = HashMap::new();
    for row in root["data"].as_array().into_iter().flatten() {
        let Some(cve) = row["cve"].as_str() else {
            continue;
        };
        let score = row["epss"]
            .as_str()
            .and_then(|value| value.parse::<f64>().ok())
            .or_else(|| row["epss"].as_f64());
        if let Some(score) = score {
            scores.insert(cve.to_string(), score);
        }
    }
    scores
}

fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b':' | b'*')
        {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_cpe_and_cve_keys() {
        assert!(matches!(
            normalize_key("CVE-2024-12345"),
            Ok(Key::Cve(value)) if value == "CVE-2024-12345"
        ));
        assert!(matches!(
            normalize_key("cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"),
            Ok(Key::Cpe(_))
        ));
        assert!(normalize_key("https://example.com/").is_err());
        assert!(normalize_key("CVE-24-1").is_err());
        assert!(normalize_key("CVE-2024-12345 extra").is_err());
    }

    #[test]
    fn reads_nvd_cvss_severity_and_english_description() {
        let root: Value = serde_json::from_str(
            r#"{"vulnerabilities":[{"cve":{"id":"CVE-2024-0001","published":"2024-01-02T00:00:00Z","descriptions":[{"lang":"es","value":"no"},{"lang":"en","value":"An issue."}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}}]}"#,
        )
        .expect("json");
        let cves = parse_nvd(&root);
        assert_eq!(cves.len(), 1);
        assert_eq!(cves[0].id, "CVE-2024-0001");
        assert_eq!(cves[0].cvss, Some(9.8));
        assert_eq!(cves[0].severity, "CRITICAL");
        assert_eq!(cves[0].description, "An issue.");
    }

    #[test]
    fn reads_kev_and_epss_by_key() {
        let kev: Value = serde_json::from_str(
            r#"{"vulnerabilities":[{"cveID":"CVE-2024-0001"},{"cveID":"CVE-2024-0002"}]}"#,
        )
        .expect("kev");
        assert!(parse_kev(&kev).contains(&"CVE-2024-0002".to_string()));

        let epss: Value = serde_json::from_str(
            r#"{"data":[{"cve":"CVE-2024-0001","epss":"0.42"},{"cve":"CVE-2024-0002","epss":"0.01"}]}"#,
        )
        .expect("epss");
        let scores = parse_epss(&epss);
        assert_eq!(scores.get("CVE-2024-0001"), Some(&0.42));
    }

    #[test]
    fn missing_cvss_is_unknown_not_invented() {
        let cve = Cve {
            id: "CVE-2024-0003".to_string(),
            cvss: None,
            severity: severity_for(None),
            description: String::new(),
            published: String::new(),
        };
        assert_eq!(cve.severity, "unknown");
    }
}
