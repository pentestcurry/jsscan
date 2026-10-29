//! `GET /api/scans/{id}/report` — the scan's findings as markdown.
//!
//! Ported from `renderSignalsReport`. Every section is reproducible by hand: the evidence
//! is verbatim and the proof-of-concept line is the request that produced it. Delta rows
//! are bookkeeping, not findings, so they are split out of the numbered sections and
//! condensed into a closing list.

use jsscan_core::model::FindingRow;
use jsscan_store::FindingRollup;

pub fn render(domain: &str, id: &str, findings: &[FindingRow], rollup: &[FindingRollup]) -> String {
    let mut out = String::new();
    out.push_str(&format!("# Signals report — {domain}\n\n"));

    let mut changes: Vec<&FindingRow> = Vec::new();
    let mut listed: Vec<&FindingRow> = Vec::new();
    for finding in findings {
        if finding.kind == "delta" {
            changes.push(finding);
        } else {
            listed.push(finding);
        }
    }

    out.push_str(&format!("Scan `{id}` · {} finding(s)", listed.len()));
    if !changes.is_empty() {
        out.push_str(&format!(
            " · {} change(s) since the previous scan",
            changes.len()
        ));
    }
    out.push_str("\n\n");
    if findings.is_empty() {
        out.push_str("No findings were recorded for this scan.\n");
        return out;
    }

    // Estate-wide patterns first: one line per (kind, evidence) seen on three or more
    // hosts, with the blast radius, so the systemic issues read before the per-host detail.
    if !rollup.is_empty() {
        out.push_str("## Estate-wide patterns (≥3 hosts)\n\n");
        for entry in rollup {
            let urls = if entry.urls > 0 {
                format!(", {} URL(s)", entry.urls)
            } else {
                String::new()
            };
            out.push_str(&format!(
                "- **{}** — {}/score {} · {} host(s){} · evidence: `{}`\n",
                entry.kind,
                entry.severity,
                entry.score,
                entry.hosts.len(),
                urls,
                entry.evidence.replace('`', "'")
            ));
        }
        out.push('\n');
    }

    for (index, finding) in listed.iter().enumerate() {
        out.push_str(&format!(
            "## {}. {} — score {} ({})\n\n",
            index + 1,
            finding.kind,
            finding.score,
            finding.severity
        ));
        if !finding.host.is_empty() {
            out.push_str(&format!("- Host: `{}`\n", finding.host));
        }
        if !finding.url.is_empty() {
            out.push_str(&format!("- URL: `{}`\n", finding.url));
        }
        if !finding.param.is_empty() {
            out.push_str(&format!("- Parameter: `{}`\n", finding.param));
        }
        out.push_str(&format!("- Detail: {}\n", finding.detail));
        // Backticks in the evidence would break the fence it sits in.
        out.push_str(&format!(
            "- Evidence: `{}`\n",
            finding.evidence.replace('`', "'")
        ));
        if !finding.url.is_empty() {
            out.push_str(&format!("\nPoC:\n\n```http\nGET {}\n```\n\n", finding.url));
        }
    }

    if !changes.is_empty() {
        out.push_str(&format!(
            "## Changes since the previous scan ({})\n\n",
            changes.len()
        ));
        for finding in changes {
            let mut location = String::new();
            if !finding.host.is_empty() {
                location.push('`');
                location.push_str(&finding.host);
                location.push('`');
            }
            if !finding.url.is_empty() {
                if !location.is_empty() {
                    location.push_str(" · ");
                }
                location.push('`');
                location.push_str(&finding.url.replace('`', "'"));
                location.push('`');
            }
            let mut line = format!("- {}", finding.detail);
            if !location.is_empty() {
                line.push_str(" — ");
                line.push_str(&location);
            }
            if !finding.evidence.is_empty() && finding.evidence != finding.url {
                line.push_str(&format!(
                    " — evidence: `{}`",
                    finding.evidence.replace('`', "'")
                ));
            }
            out.push_str(&line);
            out.push('\n');
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn finding(value: serde_json::Value) -> FindingRow {
        serde_json::from_value(value).expect("finding")
    }

    #[test]
    fn a_report_numbers_findings_and_splits_changes() {
        let findings = vec![
            finding(json!({
                "kind": "reflect", "severity": "high", "score": 95,
                "host": "a.test", "url": "https://a.test/?q=1",
                "param": "q", "evidence": "jsscan-canary", "detail": "reflected"
            })),
            finding(json!({
                "kind": "delta", "severity": "low", "score": 20,
                "host": "a.test", "url": "https://a.test/new",
                "param": "", "evidence": "https://a.test/new", "detail": "new URL"
            })),
        ];
        let report = render("a.test", "s1", &findings, &[]);

        assert!(report.starts_with("# Signals report — a.test"));
        assert!(report.contains("Scan `s1` · 1 finding(s) · 1 change(s)"));
        assert!(report.contains("## 1. reflect — score 95 (high)"));
        assert!(report.contains("```http\nGET https://a.test/?q=1\n```"));
        assert!(report.contains("## Changes since the previous scan (1)"));
        assert!(report.contains("- new URL — `a.test` · `https://a.test/new`"));
    }

    #[test]
    fn an_empty_scan_says_so() {
        let report = render("a.test", "s1", &[], &[]);
        assert!(report.contains("No findings were recorded for this scan."));
    }

    #[test]
    fn backticks_in_evidence_cannot_break_the_fence() {
        let findings = vec![finding(json!({
            "kind": "leak", "severity": "high", "score": 95,
            "host": "", "url": "", "param": "",
            "evidence": "a `quoted` value", "detail": "d"
        }))];
        let report = render("a.test", "s1", &findings, &[]);
        assert!(report.contains("Evidence: `a 'quoted' value`"));
    }
}
