//! Secrets in a fetched body.
//!
//! A thin join: the secrets engine reads bytes and produces hits; this dedupes them the
//! way the Go runner stores them.
//!
//! **The dedupe key is `(type, value)`, not the value alone.** The same credential
//! appearing under two different detectors is two findings — that is how the Go runner
//! counts them, and it is how a reviewer sees that a value matched a specific provider
//! pattern as well as the generic one.

use std::collections::HashSet;

use jsscan_secrets::{extract, extract_with_labels, Hit};

/// First occurrence of each `(type, value)` wins.
fn dedupe(hits: Vec<Hit>) -> Vec<Hit> {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut out = Vec::new();
    for hit in hits {
        let key = (hit.type_name.to_string(), hit.value.clone());
        if seen.insert(key) {
            out.push(hit);
        }
    }
    out
}

/// Every finding in a body, first occurrence wins.
pub fn scan_body(url: &str, body: &[u8]) -> Vec<Hit> {
    dedupe(extract(body, url))
}

/// The JavaScript body scan: the AST's binding names feed the label rule, which
/// can promote a credential-named entropy hit or demote a keyword claim the
/// source names something else. One extra parse per script; a non-JS body must
/// keep using [`scan_body`].
pub fn scan_js_body(url: &str, body: &[u8]) -> Vec<Hit> {
    let text = String::from_utf8_lossy(body);
    let labels = jsscan_jsparse::walk::extract_labels(&text);
    dedupe(extract_with_labels(body, url, &labels))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_credentials_are_found_and_a_placeholder_is_not() {
        let body = br#"
            const cfg = {
              github: "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
              openai: "sk-proj-7fK2mQ9xLp4Rt8Yw3Za6Bc1De5Fg0Hi9Jk",
              placeholder: "api_key = 'YOUR_API_KEY'"
            };
        "#;
        let found = scan_body("https://a.test/app.js", body);

        let values: Vec<&str> = found.iter().map(|hit| hit.value.as_str()).collect();
        assert!(
            values.iter().any(|value| value.starts_with("ghp_")),
            "a GitHub token must be found: {values:?}"
        );
        assert!(
            values.iter().any(|value| value.starts_with("sk-")),
            "an OpenAI key must be found: {values:?}"
        );
        assert!(
            !values.iter().any(|value| value.contains("YOUR_API_KEY")),
            "a placeholder is not a credential: {values:?}"
        );
    }

    #[test]
    fn the_same_value_under_the_same_type_is_stored_once() {
        let token = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
        let body = format!("const a = \"{token}\"; const b = \"{token}\";");
        let found = scan_body("https://a.test/app.js", body.as_bytes());

        let github = found.iter().filter(|hit| hit.value == token).count();
        assert_eq!(github, 1, "a repeated credential is one finding");
    }

    #[test]
    fn a_credential_binding_name_promotes_a_named_entropy_value() {
        // `masterKey` says credential without matching a provider keyword detector,
        // so the value reaches the entropy family where the label rule applies.
        let body = br#"const masterKey = "Xq7bRt2mK9pLwZ4vN8cYdF3gH6j";"#;
        let found = scan_js_body("https://a.test/app.js", body);
        assert!(
            found
                .iter()
                .any(|hit| hit.type_name == "labelled_credential"),
            "{:?}",
            found.iter().map(|hit| &hit.type_name).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_body_without_credentials_yields_nothing() {
        let found = scan_body("https://a.test/", b"<html><body>hello</body></html>");
        assert!(found.is_empty());
    }
}
