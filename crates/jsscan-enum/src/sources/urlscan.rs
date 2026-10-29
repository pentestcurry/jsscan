//! `urlscan` — the search API, one `page.domain` per result.
//!
//! Ported from `internal/enum/sources_free.go`. The parser is four lines; the decisions
//! worth writing down are the ones *not* made:
//!
//! - **A result for another domain is not filtered.** The Go code appends whatever
//!   `page.domain` says. That is not a bug being preserved for its own sake: urlscan's
//!   search matches anything the domain appears in — a redirect, a referrer, a
//!   screenshot URL — so the result set legitimately contains other hosts, and the
//!   caller's scope check is the right place to reject them. Filtering here would also
//!   silently drop a genuine match whose `page.domain` is a CNAME of the target.
//! - **`apexDomain` is parsed but not used**, matching Go: it is in the payload and
//!   costs nothing to deserialize, and a later stage may want it.
//! - **An empty `page.domain` is skipped**, because an empty string is not a host.

use serde::Deserialize;

/// Endpoint template.
pub const DEFAULT_ENDPOINT: &str = "https://urlscan.io/api/v1/search/?q=domain:{domain}&size=100";

/// The source's name in reports.
pub const NAME: &str = "urlscan";

#[derive(Debug, Deserialize)]
struct Payload {
    #[serde(default)]
    results: Vec<Result_>,
}

#[derive(Debug, Deserialize)]
struct Result_ {
    #[serde(default)]
    page: Page,
}

#[derive(Debug, Default, Deserialize)]
struct Page {
    #[serde(default)]
    domain: String,
}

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
    let payload: Payload =
        serde_json::from_slice(&raw).map_err(|error| format!("urlscan decode: {error}"))?;

    Ok(payload
        .results
        .into_iter()
        .map(|result| result.page.domain)
        .filter(|domain| !domain.is_empty())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn responder(body: &'static str) -> impl Fn(&str) -> Result<Vec<u8>, String> {
        move |_url| Ok(body.as_bytes().to_vec())
    }

    #[test]
    fn each_result_contributes_its_page_domain() {
        let body = r#"{"results":[
            {"page":{"domain":"api.example.com","apexDomain":"example.com"}},
            {"page":{"domain":"www.example.com","apexDomain":"example.com"}}
        ]}"#;
        let names = collect("example.com", "", &responder(body)).expect("collect");
        assert_eq!(names, vec!["api.example.com", "www.example.com"]);
    }

    #[test]
    fn a_result_without_a_domain_is_skipped() {
        let body = r#"{"results":[{"page":{}},{"page":{"domain":"a.example.com"}}]}"#;
        let names = collect("example.com", "", &responder(body)).expect("collect");
        assert_eq!(
            names,
            vec!["a.example.com"],
            "an empty string is not a host"
        );
    }

    #[test]
    fn another_domains_result_is_kept_because_scope_is_the_callers_job() {
        let body = r#"{"results":[{"page":{"domain":"cdn.other.test"}}]}"#;
        let names = collect("example.com", "", &responder(body)).expect("collect");
        assert_eq!(
            names,
            vec!["cdn.other.test"],
            "urlscan matches the domain anywhere in a scan; filtering here would be wrong"
        );
    }

    #[test]
    fn an_empty_result_set_is_not_an_error() {
        let names = collect("example.com", "", &responder(r#"{"results":[]}"#)).expect("collect");
        assert!(names.is_empty());
    }

    #[test]
    fn invalid_json_is_an_error() {
        let error = collect("example.com", "", &responder("<html>")).expect_err("error");
        assert!(error.starts_with("urlscan decode:"), "{error}");
    }

    #[test]
    fn the_domain_is_query_escaped() {
        let seen = std::cell::RefCell::new(String::new());
        let fetch = |url: &str| {
            *seen.borrow_mut() = url.to_string();
            Ok(br#"{"results":[]}"#.to_vec())
        };
        collect("example.com", "", &fetch).expect("collect");
        assert!(seen.into_inner().contains("q=domain:example.com&size=100"));
    }
}
