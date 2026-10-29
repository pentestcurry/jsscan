//! Certificate and aggregate host lists as evidence rows.
//!
//! Two shapes, one rule each:
//!
//! - **Cert Spotter** returns JSON with `dns_names` per issuance, and a wildcard
//!   certificate names its host as `*.example.com`. The Go code **strips the `*.` and
//!   records the bare name** — the opposite of the enumeration sources, which keep the
//!   pattern so the parent can be recorded. The difference is deliberate: here the name
//!   is evidence that a certificate *exists* for the host, and the wildcard form is
//!   evidence about the same host, not about a pattern.
//! - **RapidDNS** is HTML, so its names come out with a regex anchored on the domain.
//!
//! Both filter to the domain's own namespace and dedupe, because two issuances
//! legitimately name the same host and a certificate list is full of repeats. Both cap
//! at 500 with a warning rather than silently truncating.
//!
//! Ported from `internal/evidence/hostlists.go` (the parsers only; the HTTP is injected).

use std::collections::HashSet;

use crate::openapi::Row;

/// Most names one source may contribute.
pub const CAP: usize = 500;

/// What a parse produced: rows plus anything the operator should know.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parsed {
    pub rows: Vec<Row>,
    pub warnings: Vec<String>,
}

/// Parse a Cert Spotter `/issuances` response.
pub fn certspotter(domain: &str, body: &[u8]) -> Parsed {
    let domain = domain.trim().to_lowercase();
    let mut out = Parsed::default();
    if domain.is_empty() {
        out.warnings.push("certspotter: empty domain".to_string());
        return out;
    }

    let issuances: Vec<Issuance> = match serde_json::from_slice(body) {
        Ok(issuances) => issuances,
        Err(error) => {
            out.warnings
                .push(format!("certspotter: invalid JSON: {error}"));
            return out;
        }
    };

    let mut seen: HashSet<String> = HashSet::new();
    for issuance in issuances {
        for raw in issuance.dns_names {
            // The wildcard marker is stripped: the certificate is evidence about the
            // host, and `*.` describes the certificate, not the name.
            let name = raw.trim_start_matches("*.").trim().to_lowercase();
            if name.is_empty() || seen.contains(&name) {
                continue;
            }
            if name != domain && !name.ends_with(&format!(".{domain}")) {
                continue;
            }
            seen.insert(name.clone());
            out.rows.push(host_row("certspotter", &name));
            if out.rows.len() >= CAP {
                out.warnings
                    .push(format!("certspotter: capped at {CAP} names"));
                return out;
            }
        }
    }
    out
}

/// Parse a RapidDNS subdomain page.
pub fn rapiddns(domain: &str, body: &[u8]) -> Parsed {
    let domain = domain.trim().to_lowercase();
    let mut out = Parsed::default();
    if domain.is_empty() {
        out.warnings.push("rapiddns: empty domain".to_string());
        return out;
    }

    let text = String::from_utf8_lossy(body).into_owned();
    let pattern = format!(r"(?i)[a-z0-9][a-z0-9._-]*\.{}", regex::escape(&domain));
    let Ok(regex) = regex::Regex::new(&pattern) else {
        out.warnings.push("rapiddns: pattern failed".to_string());
        return out;
    };

    let mut seen: HashSet<String> = HashSet::new();
    for found in regex.find_iter(&text) {
        let name = found.as_str().to_lowercase();
        let name = name.trim_end_matches('.').to_string();
        if name.is_empty() || seen.contains(&name) {
            continue;
        }
        if name != domain && !name.ends_with(&format!(".{domain}")) {
            continue;
        }
        seen.insert(name.clone());
        out.rows.push(host_row("rapiddns", &name));
        if out.rows.len() >= CAP {
            out.warnings
                .push(format!("rapiddns: capped at {CAP} names"));
            break;
        }
    }
    out
}

/// Parse a urlscan search response into page rows.
///
/// Only the search-result pages are evidence here: the result-detail API needs a key, so
/// this adapter records what a scan referenced and says so in a warning rather than
/// pretending the set is complete. A result whose `page.domain` is empty takes its host
/// from the URL, and the URL itself is the dedupe key because one scan can reference the
/// same page under two names.
pub fn urlscan(domain: &str, body: &[u8]) -> Parsed {
    let domain = domain.trim().to_lowercase();
    let mut out = Parsed::default();
    if domain.is_empty() {
        out.warnings.push("urlscan: empty domain".to_string());
        return out;
    }

    let payload: UrlscanPayload = match serde_json::from_slice(body) {
        Ok(payload) => payload,
        Err(error) => {
            out.warnings.push(format!("urlscan: invalid JSON: {error}"));
            return out;
        }
    };

    let mut seen: HashSet<String> = HashSet::new();
    for result in payload.results {
        let raw = if !result.page.url.is_empty() {
            result.page.url
        } else {
            result.task.url
        };
        if raw.is_empty() || !seen.insert(raw.clone()) {
            continue;
        }
        let mut host = result.page.domain.trim().to_lowercase();
        if host.is_empty() {
            host = url::Url::parse(&raw)
                .ok()
                .and_then(|parsed| parsed.host_str().map(|host| host.to_string()))
                .unwrap_or_default();
        }
        out.rows.push(Row {
            source: "urlscan".to_string(),
            host,
            kind: "page".to_string(),
            url: raw,
            title: "urlscan".to_string(),
            ..Default::default()
        });
    }
    out.warnings.push(
        "urlscan: result details require an API key; only search-result pages were stored"
            .to_string(),
    );
    out
}

fn host_row(source: &str, name: &str) -> Row {
    Row {
        source: source.to_string(),
        host: name.to_string(),
        kind: "host".to_string(),
        url: format!("https://{name}"),
        title: source.to_string(),
        ..Default::default()
    }
}

#[derive(serde::Deserialize)]
struct Issuance {
    #[serde(default)]
    dns_names: Vec<String>,
}

#[derive(serde::Deserialize)]
struct UrlscanPayload {
    #[serde(default)]
    results: Vec<UrlscanResult>,
}

#[derive(Default, serde::Deserialize)]
struct UrlscanResult {
    #[serde(default)]
    page: UrlscanPage,
    #[serde(default)]
    task: UrlscanTask,
}

#[derive(Default, serde::Deserialize)]
struct UrlscanPage {
    #[serde(default)]
    url: String,
    #[serde(default)]
    domain: String,
}

#[derive(Default, serde::Deserialize)]
struct UrlscanTask {
    #[serde(default)]
    url: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certspotter_names_become_host_rows() {
        let body = br#"[
            {"dns_names":["api.example.com","www.example.com"]},
            {"dns_names":["api.example.com"]}
        ]"#;
        let parsed = certspotter("example.com", body);
        let hosts: Vec<&str> = parsed.rows.iter().map(|row| row.host.as_str()).collect();
        assert_eq!(
            hosts,
            vec!["api.example.com", "www.example.com"],
            "duplicates collapse"
        );
        assert!(parsed.rows.iter().all(|row| row.kind == "host"));
    }

    #[test]
    fn a_wildcard_name_is_recorded_without_its_marker() {
        let body = br#"[{"dns_names":["*.example.com"]}]"#;
        let parsed = certspotter("example.com", body);
        assert_eq!(parsed.rows.len(), 1);
        assert_eq!(
            parsed.rows[0].host, "example.com",
            "the certificate is evidence about the host; the pattern is not the name"
        );
    }

    #[test]
    fn names_outside_the_domain_are_dropped() {
        let body = br#"[{"dns_names":["other.test","notexample.com","a.example.com"]}]"#;
        let parsed = certspotter("example.com", body);
        let hosts: Vec<&str> = parsed.rows.iter().map(|row| row.host.as_str()).collect();
        assert_eq!(
            hosts,
            vec!["a.example.com"],
            "a suffix is not a subdomain: notexample.com must not pass"
        );
    }

    #[test]
    fn the_cap_is_reported_not_silent() {
        let names: Vec<String> = (0..CAP + 20)
            .map(|index| format!("\"h{index}.example.com\""))
            .collect();
        let body = format!("[{{\"dns_names\":[{}]}}]", names.join(","));
        let parsed = certspotter("example.com", body.as_bytes());

        assert_eq!(parsed.rows.len(), CAP);
        assert!(parsed
            .warnings
            .iter()
            .any(|warning| warning.contains("capped")));
    }

    #[test]
    fn invalid_json_is_a_warning_not_a_failure() {
        let parsed = certspotter("example.com", b"<html>");
        assert!(parsed.rows.is_empty());
        assert_eq!(parsed.warnings.len(), 1);
        assert!(parsed.warnings[0].contains("invalid JSON"));
    }

    #[test]
    fn rapiddns_finds_names_in_a_page() {
        let body = br#"<table><tr><td>api.example.com</td></tr>
                        <tr><td>www.example.com</td></tr>
                        <tr><td>other.test</td></tr></table>"#;
        let parsed = rapiddns("example.com", body);
        let hosts: Vec<&str> = parsed.rows.iter().map(|row| row.host.as_str()).collect();
        assert_eq!(hosts, vec!["api.example.com", "www.example.com"]);
    }

    #[test]
    fn rapiddns_does_not_match_a_lookalike_suffix() {
        let body = b"<td>notexample.com</td><td>x.example.com</td>";
        let parsed = rapiddns("example.com", body);
        let hosts: Vec<&str> = parsed.rows.iter().map(|row| row.host.as_str()).collect();
        assert_eq!(hosts, vec!["x.example.com"]);
    }

    #[test]
    fn an_empty_domain_is_refused_before_parsing() {
        assert_eq!(certspotter("", b"[]").rows.len(), 0);
        assert!(!certspotter("", b"[]").warnings.is_empty());
    }

    #[test]
    fn urlscan_results_become_page_rows() {
        let body = br#"{"results":[
            {"page":{"url":"https://a.test/x","domain":"a.test"}},
            {"page":{"url":"https://a.test/x","domain":"a.test"}},
            {"task":{"url":"https://b.test/y"}}
        ]}"#;
        let parsed = urlscan("example.com", body);

        assert_eq!(parsed.rows.len(), 2, "the repeated URL collapses");
        assert_eq!(parsed.rows[0].kind, "page");
        assert_eq!(parsed.rows[0].source, "urlscan");
        assert_eq!(parsed.rows[0].host, "a.test");
        assert_eq!(
            parsed.rows[1].host, "b.test",
            "a task URL without a page domain still names its host"
        );
    }

    #[test]
    fn a_urlscan_page_url_wins_over_the_task_url() {
        let body = br#"{"results":[{"page":{"url":"https://a.test/page"},"task":{"url":"https://a.test/task"}}]}"#;
        let parsed = urlscan("example.com", body);
        assert_eq!(parsed.rows[0].url, "https://a.test/page");
    }

    #[test]
    fn urlscan_says_it_only_stored_search_results() {
        let parsed = urlscan("example.com", br#"{"results":[]}"#);
        assert!(parsed.rows.is_empty());
        assert_eq!(parsed.warnings.len(), 1);
        assert!(parsed.warnings[0].contains("API key"));
    }

    #[test]
    fn invalid_urlscan_json_is_a_warning() {
        let parsed = urlscan("example.com", b"<html>");
        assert!(parsed.rows.is_empty());
        assert!(parsed.warnings[0].contains("invalid JSON"));
    }

    #[test]
    fn an_empty_urlscan_domain_is_refused() {
        let parsed = urlscan("", br#"{"results":[]}"#);
        assert!(parsed.rows.is_empty());
        assert!(parsed.warnings[0].contains("empty domain"));
    }
}
