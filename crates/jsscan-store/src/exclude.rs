//! Paste-to-scope parsing and the exclusion writers.
//!
//! Ported from `internal/platform/scope.go` and the `SetExclusions` /
//! `SetURLExclusions` writers. The parsers accept what an operator actually pastes: a
//! numbered list, bullets, bare hosts, full URLs, and stray blank lines. Anything that is
//! not host-shaped is dropped rather than guessed at — an exclusion that silently means
//! something else is worse than one the operator has to retype.

use std::sync::OnceLock;

use anyhow::Result;
use regex::Regex;

use crate::store::Store;

#[allow(clippy::expect_used)]
fn numbered_prefix() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^\s*(?:\d+[.)\-:\]]\s*|\d+\s+)").expect("numbering"))
}

#[allow(clippy::expect_used)]
fn bullet_prefix() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^\s*[-*•]\s+").expect("bullet"))
}

/// A pasted out-of-scope list as normalised hostnames.
pub fn parse_exclude_text(text: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for line in text.split('\n') {
        let host = normalize_exclude_line(line);
        if host.is_empty() {
            continue;
        }
        if seen.insert(host.clone()) {
            out.push(host);
        }
    }
    out
}

fn normalize_exclude_line(line: &str) -> String {
    let mut text = line.trim().to_string();
    if text.is_empty() {
        return String::new();
    }
    text = numbered_prefix().replace_all(&text, "").to_string();
    text = bullet_prefix().replace_all(&text, "").to_string();
    let text = text.trim();
    if text.is_empty() || text.bytes().all(|byte| byte.is_ascii_digit()) {
        return String::new();
    }
    let mut text = text.to_lowercase();
    text = text.trim_end_matches('.').to_string();
    if let Some(index) = text.find("://") {
        text = text[index + 3..].to_string();
    }
    if let Some(index) = text.find(['/', '?', '#']) {
        text.truncate(index);
    }
    if let Some(index) = text.find(':') {
        text.truncate(index);
    }
    let text = text.trim();
    if text.is_empty() || !text.contains('.') {
        return String::new();
    }
    text.to_string()
}

/// A pasted list as URL-exclusion patterns: full URLs keep their path, bare hosts stay
/// hosts.
pub fn parse_url_exclude_text(text: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for line in text.split('\n') {
        let pattern = normalize_url_exclude_line(line);
        if pattern.is_empty() {
            continue;
        }
        if seen.insert(pattern.clone()) {
            out.push(pattern);
        }
    }
    out
}

fn normalize_url_exclude_line(line: &str) -> String {
    let mut text = line.trim().to_string();
    if text.is_empty() {
        return String::new();
    }
    text = numbered_prefix().replace_all(&text, "").to_string();
    text = bullet_prefix().replace_all(&text, "").to_string();
    let text = text.trim();
    if text.is_empty() || text.bytes().all(|byte| byte.is_ascii_digit()) {
        return String::new();
    }
    let mut lowered = text.to_lowercase();
    lowered = lowered.trim_end_matches('.').to_string();

    // Full URL: drop the query/fragment, keep the path, drop a trailing slash.
    if let Some(index) = lowered.find("://") {
        let mut rest = &lowered[index + 3..];
        if let Some(cut) = rest.find(['?', '#']) {
            rest = &rest[..cut];
        }
        let joined = format!("{}{}", &lowered[..index + 3], rest);
        return joined.trim_end_matches('/').to_string();
    }
    // Scheme-less URL: a host part with a path, where the host is host-shaped.
    if let Some(index) = lowered.find(['/', '?', '#']) {
        let host = &lowered[..index];
        let path = &lowered[index..];
        if host.contains('.') {
            return format!("{}{}", host, path.trim_end_matches('/'));
        }
    }
    normalize_exclude_line(line)
}

impl Store {
    /// Replace a scan's out-of-scope host list.
    pub fn set_exclusions(&self, scan_id: &str, hosts: &[String]) -> Result<()> {
        let mut conn = self.db();
        let transaction = conn.transaction()?;
        transaction.execute("DELETE FROM scan_exclusions WHERE scan_id=?1", [scan_id])?;
        for host in hosts {
            let host = host.trim().to_lowercase();
            if host.is_empty() {
                continue;
            }
            transaction.execute(
                "INSERT INTO scan_exclusions (scan_id, host) VALUES (?1, ?2)",
                [scan_id, host.as_str()],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Replace a scan's URI out-of-scope patterns (hosts or full URLs).
    pub fn set_url_exclusions(&self, scan_id: &str, patterns: &[String]) -> Result<()> {
        let mut conn = self.db();
        let transaction = conn.transaction()?;
        transaction.execute(
            "DELETE FROM scan_url_exclusions WHERE scan_id=?1",
            [scan_id],
        )?;
        for pattern in patterns {
            let pattern = pattern.trim().to_lowercase();
            if pattern.is_empty() {
                continue;
            }
            transaction.execute(
                "INSERT INTO scan_url_exclusions (scan_id, pattern) VALUES (?1, ?2)",
                [scan_id, pattern.as_str()],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_numbered_and_bulleted_list_becomes_hosts() {
        let text = "1. staging.example.com\n2) old.example.com\n  - vendor.example.com\n\
                    plain.example.com\n3\n\nhttps://url.example/path?q=1\n";
        assert_eq!(
            parse_exclude_text(text),
            vec![
                "staging.example.com",
                "old.example.com",
                "vendor.example.com",
                "plain.example.com",
                "url.example",
            ]
        );
    }

    #[test]
    fn a_lone_integer_or_a_bare_word_is_not_a_host() {
        assert!(parse_exclude_text("3\n4\ninternal\n").is_empty());
    }

    #[test]
    fn url_patterns_keep_their_path_and_drop_the_query() {
        assert_eq!(
            parse_url_exclude_text("https://a.example/private/?x=1\nb.example/api\n"),
            vec!["https://a.example/private", "b.example/api"]
        );
    }

    #[test]
    fn the_writers_replace_the_whole_list() {
        let dir = jsscan_core::testtemp::TestDir::new();
        let store = Store::open(dir.db_path()).expect("open");
        let options: jsscan_core::model::Options =
            serde_json::from_value(serde_json::json!({"domain": "a.test"})).expect("options");
        store.create_scan("s1", &options).expect("create");

        store
            .set_exclusions("s1", &["a.example".into(), "b.example".into()])
            .expect("set");
        assert_eq!(
            crate::load_exclusions(&store, "s1").expect("read"),
            vec!["a.example", "b.example"]
        );

        store
            .set_exclusions("s1", &["only.example".into()])
            .expect("replace");
        assert_eq!(
            crate::load_exclusions(&store, "s1").expect("read"),
            vec!["only.example"],
            "an edit replaces rather than appends"
        );

        store
            .set_url_exclusions("s1", &["https://a.example/private".into()])
            .expect("urls");
        assert_eq!(
            crate::load_url_exclusions(&store, "s1").expect("read"),
            vec!["https://a.example/private"]
        );

        store.set_exclusions("s1", &[]).expect("clear");
        assert!(crate::load_exclusions(&store, "s1")
            .expect("read")
            .is_empty());
    }
}
