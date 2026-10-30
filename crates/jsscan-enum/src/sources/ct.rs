//! `ct` — Certificate Transparency through crt.sh.
//!
//! Ported from `internal/enum/http.go`. The log is the highest-value source and the only
//! one that works against a wildcarded domain, because a catch-all DNS record does not
//! retroactively issue certificates.
//!
//! One certificate covers many names, and crt.sh returns them newline-delimited inside
//! `name_value`. The lines are kept as-is: dedupe and normalisation belong to the caller,
//! and a `*.` marker is information about the certificate, not a name to tidy away here.

/// Endpoint template.
pub const DEFAULT_ENDPOINT: &str = "https://crt.sh/?q={domain}&output=json";

pub const NAME: &str = "ct";

#[derive(serde::Deserialize)]
struct Entry {
    #[serde(default)]
    name_value: String,
}

/// Fetch and parse the crt.sh answer for `domain`.
pub fn collect(
    domain: &str,
    endpoint: &str,
    fetch: &dyn Fn(&str) -> Result<Vec<u8>, String>,
) -> Result<Vec<String>, String> {
    let template = if endpoint.is_empty() {
        DEFAULT_ENDPOINT
    } else {
        endpoint
    };
    let url = super::build_url(template, domain);
    if url.contains("{domain}") {
        return Err(format!("{NAME}: unsubstituted placeholder in {template:?}"));
    }

    let raw = fetch(&url)?;
    let entries: Vec<Entry> =
        serde_json::from_slice(&raw).map_err(|error| format!("{NAME}: decode: {error}"))?;

    let mut names = Vec::new();
    for entry in entries {
        for name in entry.name_value.split('\n') {
            let name = name.trim();
            if !name.is_empty() {
                names.push(name.to_string());
            }
        }
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn responder(body: &'static str) -> impl Fn(&str) -> Result<Vec<u8>, String> {
        move |_url| Ok(body.as_bytes().to_vec())
    }

    #[test]
    fn one_certificate_yields_every_name_on_its_own_line() {
        let body = r#"[{"name_value":"api.example.com\nwww.example.com"}]"#;
        let names = collect("example.com", "", &responder(body)).expect("collect");
        assert_eq!(names, vec!["api.example.com", "www.example.com"]);
    }

    #[test]
    fn wildcards_are_kept_for_the_caller_to_judge() {
        let body = r#"[{"name_value":"*.example.com"}]"#;
        let names = collect("example.com", "", &responder(body)).expect("collect");
        assert_eq!(names, vec!["*.example.com"]);
    }

    #[test]
    fn a_bad_document_is_an_error_not_an_empty_list() {
        let error = collect("example.com", "", &responder("not json")).expect_err("error");
        assert!(error.starts_with("ct: decode:"), "{error}");
    }
}
