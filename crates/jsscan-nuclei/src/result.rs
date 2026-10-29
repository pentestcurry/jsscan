//! The finding shape, and the JSONL reader.
//!
//! The one rule that matters is in [`Result::normalise`]: **nuclei v3 nests `severity`,
//! `tags`, `reference` and `description` under `info`, while v2 put them at the top
//! level.** The Go comment records what reading only the top level cost — every finding
//! arrived with an empty severity, so the severity filters and the severity summary never
//! had anything to work with. The nested block wins when it is present, because that is
//! what the running binaries write.
//!
//! Parsing is line-oriented because nuclei emits one JSON object per line; a malformed
//! line is skipped rather than failing the run, since a scan's worth of results should not
//! be lost to one bad line.

use serde::{Deserialize, Serialize};

/// One finding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Result {
    #[serde(rename = "template-id", default)]
    pub template_id: String,
    #[serde(default)]
    pub template: String,
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub host: String,
    #[serde(rename = "matched-at", default)]
    pub matched_at: String,
    #[serde(rename = "matcher-name", default)]
    pub matcher_name: String,
    #[serde(
        rename = "extractor-results",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub extractor_results: Option<std::collections::BTreeMap<String, Vec<String>>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    /// Kept as the raw string: this crate has no date library, and a wrong parse is worse
    /// than a faithful string.
    #[serde(
        rename = "timestamp",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub timestamp: String,
    #[serde(
        rename = "curl-command",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub curl_command: String,
    #[serde(default)]
    pub info: Info,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub reference: Vec<String>,
    #[serde(default)]
    pub description: String,
}

/// The template's own metadata, as v3 nests it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Info {
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub reference: Vec<String>,
    #[serde(default)]
    pub description: String,
}

impl Result {
    /// Fold the nested `info` block into the flat fields.
    ///
    /// The nested block wins: it is what the running nuclei writes, and preferring the
    /// top level is the bug the Go comment records.
    pub fn normalise(&mut self) {
        if !self.info.severity.is_empty() {
            self.severity = self.info.severity.clone();
        }
        if !self.info.tags.is_empty() {
            self.tags = self.info.tags.clone();
        }
        if !self.info.reference.is_empty() {
            self.reference = self.info.reference.clone();
        }
        if !self.info.description.is_empty() {
            self.description = self.info.description.clone();
        }
    }
}

/// Parse one JSONL line, normalised.
pub fn parse_line(line: &str) -> Option<Result> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut result: Result = serde_json::from_str(trimmed).ok()?;
    result.normalise();
    Some(result)
}

/// Parse a whole JSONL body, skipping lines that are not results.
pub fn parse_jsonl(body: &[u8]) -> Vec<Result> {
    String::from_utf8_lossy(body)
        .lines()
        .filter_map(parse_line)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_v3_result_takes_its_severity_from_the_info_block() {
        let line = r#"{"template-id":"CVE-2024-1","host":"https://a.test","matched-at":"https://a.test/x",
                       "info":{"severity":"critical","tags":["cve"],"description":"bad"}}"#;
        let result = parse_line(line).expect("parsed");
        assert_eq!(result.severity, "critical");
        assert_eq!(result.tags, vec!["cve"]);
        assert_eq!(result.description, "bad");
        assert_eq!(result.template_id, "CVE-2024-1");
    }

    #[test]
    fn a_v2_result_keeps_its_top_level_fields() {
        let line = r#"{"template-id":"old","severity":"high","tags":["legacy"]}"#;
        let result = parse_line(line).expect("parsed");
        assert_eq!(result.severity, "high", "no info block to override it");
        assert_eq!(result.tags, vec!["legacy"]);
    }

    #[test]
    fn the_nested_block_wins_when_both_are_present() {
        let line = r#"{"severity":"low","info":{"severity":"critical"}}"#;
        let result = parse_line(line).expect("parsed");
        assert_eq!(
            result.severity, "critical",
            "the running nuclei writes the nested block; preferring the top level was the bug"
        );
    }

    #[test]
    fn an_empty_info_field_does_not_erase_the_top_level_one() {
        let line = r#"{"severity":"medium","info":{"severity":""}}"#;
        let result = parse_line(line).expect("parsed");
        assert_eq!(result.severity, "medium");
    }

    #[test]
    fn a_body_of_lines_skips_the_malformed_ones() {
        let body = b"{\"template-id\":\"a\"}\nnot json\n{\"template-id\":\"b\"}\n";
        let results = parse_jsonl(body);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].template_id, "a");
        assert_eq!(results[1].template_id, "b");
    }

    #[test]
    fn extractor_results_survive_the_round_trip() {
        let line = r#"{"template-id":"x","extractor-results":{"token":["abc"]}}"#;
        let result = parse_line(line).expect("parsed");
        let extracted = result.extractor_results.expect("results");
        assert_eq!(extracted.get("token"), Some(&vec!["abc".to_string()]));
    }

    #[test]
    fn dasherised_keys_are_read() {
        let line = r#"{"template-id":"t","matched-at":"https://a.test/p","curl-command":"curl x","matcher-name":"m","type":"http"}"#;
        let result = parse_line(line).expect("parsed");
        assert_eq!(result.matched_at, "https://a.test/p");
        assert_eq!(result.curl_command, "curl x");
        assert_eq!(result.matcher_name, "m");
        assert_eq!(result.kind, "http");
    }
}
