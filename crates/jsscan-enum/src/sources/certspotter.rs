//! `certspotter` — the second Certificate Transparency reader.
//!
//! Ported from `internal/enum/http.go`. Redundancy is not decoration: crt.sh failed
//! repeatedly during the Go measurements (502, 429 and 404 in one session), and a
//! single-reader design turns that into an empty result rather than a degraded one.
//!
//! `match_wildcards=true` is part of the endpoint, not a choice this parser makes: the
//! wildcard names are recorded the way the certificate records them and the caller decides
//! what they mean.

pub const DEFAULT_ENDPOINT: &str = "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names&match_wildcards=true";

pub const NAME: &str = "certspotter";

#[derive(serde::Deserialize)]
struct Entry {
    #[serde(default)]
    dns_names: Vec<String>,
}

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
    let entries: Vec<Entry> =
        serde_json::from_slice(&raw).map_err(|error| format!("{NAME}: decode: {error}"))?;

    let mut names = Vec::new();
    for entry in entries {
        names.extend(entry.dns_names);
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
    fn every_issuance_contributes_its_names() {
        let body = r#"[
            {"dns_names":["api.example.com","*.example.com"]},
            {"dns_names":["www.example.com"]}
        ]"#;
        let names = collect("example.com", "", &responder(body)).expect("collect");
        assert_eq!(
            names,
            vec!["api.example.com", "*.example.com", "www.example.com"]
        );
    }

    #[test]
    fn the_endpoint_asks_for_wildcards() {
        let seen = std::cell::RefCell::new(String::new());
        let fetch = |url: &str| {
            *seen.borrow_mut() = url.to_string();
            Ok(b"[]".to_vec())
        };
        collect("example.com", "", &fetch).expect("collect");
        assert!(seen.into_inner().contains("match_wildcards=true"));
    }

    #[test]
    fn a_bad_document_is_an_error() {
        let error = collect("example.com", "", &responder("{")).expect_err("error");
        assert!(error.starts_with("certspotter: decode:"), "{error}");
    }
}
