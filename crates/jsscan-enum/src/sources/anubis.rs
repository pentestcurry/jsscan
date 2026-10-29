//! `anubis` — an aggregated subdomain list, as a plain JSON array of names.
//!
//! Ported from `internal/enum/sources_free.go`. The whole parser is one line, and that
//! is the point of including it: the source is an aggregate of other lists, so what it
//! contributes is *coverage*, not independent evidence. That is exactly what
//! `compare.rs` measures — a source whose names are all reported by others earns no
//! credit, and an aggregate usually earns little.
//!
//! Nothing is filtered or normalised here. A name that is not a hostname is rejected
//! later by `normalize_subdomain`, which records the reason; rejecting it here would
//! hide that the source emits junk.

/// Endpoint template.
pub const DEFAULT_ENDPOINT: &str = "https://jonlu.ca/anubis/subdomains/{domain}";

/// The source's name in reports.
pub const NAME: &str = "anubis";

/// Fetch and parse the host list for `domain`.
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

    let raw = fetch(&url)?;
    let names: Vec<String> =
        serde_json::from_slice(&raw).map_err(|error| format!("anubis decode: {error}"))?;
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn responder(body: &'static str) -> impl Fn(&str) -> Result<Vec<u8>, String> {
        move |_url| Ok(body.as_bytes().to_vec())
    }

    #[test]
    fn a_plain_array_is_the_whole_response() {
        let body = r#"["api.example.com","www.example.com"]"#;
        let names = collect("example.com", "", &responder(body)).expect("collect");
        assert_eq!(names, vec!["api.example.com", "www.example.com"]);
    }

    #[test]
    fn an_empty_array_is_an_empty_result() {
        assert!(collect("example.com", "", &responder("[]"))
            .expect("collect")
            .is_empty());
    }

    #[test]
    fn junk_names_are_passed_through_for_the_normaliser_to_reject() {
        let body = r#"["not a host","api.example.com"]"#;
        let names = collect("example.com", "", &responder(body)).expect("collect");
        assert_eq!(
            names,
            vec!["not a host", "api.example.com"],
            "filtering here would hide that the source emits junk"
        );
    }

    #[test]
    fn an_object_instead_of_an_array_is_an_error() {
        let error = collect("example.com", "", &responder(r#"{"names":[]}"#)).expect_err("error");
        assert!(error.starts_with("anubis decode:"), "{error}");
    }

    #[test]
    fn the_domain_is_path_escaped() {
        let seen = std::cell::RefCell::new(String::new());
        let fetch = |url: &str| {
            *seen.borrow_mut() = url.to_string();
            Ok(b"[]".to_vec())
        };
        collect("example.com", "", &fetch).expect("collect");
        assert_eq!(
            seen.into_inner(),
            "https://jonlu.ca/anubis/subdomains/example.com"
        );
    }
}
