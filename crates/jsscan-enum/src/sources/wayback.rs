//! `wayback` — the CDX index, as `[[header],[row],...]`.
//!
//! Ported from `internal/enum/sources_free.go`. Three details are the port:
//!
//! - **The first row may be a header**, recognised by its first cell being `original`.
//!   Treating it as data yields a "host" called `original`.
//! - **Names are not deduped here.** CDX returns one row per capture, so the same host
//!   appears thousands of times; deduplication belongs to the union in `compare`, and
//!   doing it here would hide how much of a source's count is repetition.
//! - **Wildcards are kept.** A `*.example.com` capture is not a host and never will be,
//!   but `normalize_subdomain` knows that and records the parent — dropping it here
//!   would lose the fact that the domain has a catch-all.
//!
//! The Go comment also records a limitation rather than a preference: this source
//! queries the whole domain, while `internal/evidence` queries CDX host by host and
//! found 21 API paths this source never saw. Same API, different question.

/// Endpoint template.
pub const DEFAULT_ENDPOINT: &str = "https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit=500";

/// The source's name in reports.
pub const NAME: &str = "wayback";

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
    let rows: Vec<Vec<String>> =
        serde_json::from_slice(&raw).map_err(|error| format!("wayback decode: {error}"))?;

    let mut names = Vec::with_capacity(rows.len());
    for (index, row) in rows.iter().enumerate() {
        if index == 0 && row.first().map(|cell| cell.as_str()) == Some("original") {
            continue;
        }
        let Some(first) = row.first() else {
            continue;
        };
        if let Some(host) = host_from_url(first) {
            if !host.is_empty() {
                names.push(host);
            }
        }
    }

    Ok(names)
}

/// A URL or bare host, reduced to its hostname.
pub fn host_from_url(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let candidate = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    };
    let parsed = url::Url::parse(&candidate).ok()?;
    parsed
        .host_str()
        .map(|host| host.trim_end_matches('.').to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn responder(body: &'static str) -> impl Fn(&str) -> Result<Vec<u8>, String> {
        move |_url| Ok(body.as_bytes().to_vec())
    }

    #[test]
    fn the_header_row_is_not_data() {
        let body = r#"[["original"],["https://api.example.com/v1"],["http://www.example.com/x"]]"#;
        let names = collect("example.com", "", &responder(body)).expect("collect");
        assert_eq!(names, vec!["api.example.com", "www.example.com"]);
    }

    #[test]
    fn repeated_captures_are_not_deduped_here() {
        let body = r#"[["original"],["https://api.example.com/a"],["https://api.example.com/b"]]"#;
        let names = collect("example.com", "", &responder(body)).expect("collect");
        assert_eq!(
            names,
            vec!["api.example.com", "api.example.com"],
            "the union dedupes; this source reports what it saw"
        );
    }

    #[test]
    fn a_wildcard_capture_is_kept_so_the_parent_can_be_recorded() {
        let body = r#"[["original"],["*.example.com/*"]]"#;
        let names = collect("example.com", "", &responder(body)).expect("collect");
        assert_eq!(names, vec!["*.example.com"]);
    }

    #[test]
    fn a_bare_host_is_parsed_as_one() {
        assert_eq!(
            host_from_url("api.example.com").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            host_from_url("HTTPS://API.Example.COM.:8443/x").as_deref(),
            Some("api.example.com"),
            "case, port and trailing dot are removed"
        );
        assert_eq!(host_from_url(""), None);
    }

    #[test]
    fn invalid_json_is_an_error() {
        let error = collect("example.com", "", &responder("not json")).expect_err("error");
        assert!(error.starts_with("wayback decode:"), "{error}");
    }

    #[test]
    fn wayback_limit_is_500() {
        assert!(DEFAULT_ENDPOINT.contains("limit=500"), "{DEFAULT_ENDPOINT}");
        assert!(!DEFAULT_ENDPOINT.contains("limit=5000"));
    }

    #[test]
    fn the_endpoint_gets_the_domain() {
        let seen = std::cell::RefCell::new(String::new());
        let fetch = |url: &str| {
            *seen.borrow_mut() = url.to_string();
            Ok(b"[]".to_vec())
        };
        collect("example.com", "", &fetch).expect("collect");
        assert!(seen.into_inner().contains("url=*.example.com/*"));
    }
}
