//! Enumeration as a scan stage: the four passive sources, wired to the scan's fetch.
//!
//! The parsers live in `jsscan-enum` and know nothing about HTTP; this adapts the scan's
//! injected fetch to them, so a scan that asks for enumeration gets names without the
//! runner growing a second HTTP client.
//!
//! **What a scan does with the result** is deliberately the caller's choice: this
//! returns the names and the honest counts (found, rejected, sources that failed,
//! sources skipped because the domain is wildcarded). Turning names into seeds is a
//! scope decision, and scope decisions belong to the caller that knows the operator's
//! intent.

use jsscan_enum::discover::{discover, Discovered, Source};
use jsscan_enum::sources::{anubis, hackertarget, urlscan, wayback};

/// A source's parser: `(domain, endpoint, fetch)` → names.
type Parser =
    fn(&str, &str, &dyn Fn(&str) -> Result<Vec<u8>, String>) -> Result<Vec<String>, String>;

/// One source, adapted to the scan's fetch.
struct Http<'a> {
    name: &'static str,
    endpoint: &'static str,
    fetch: &'a dyn Fn(&str) -> Result<Vec<u8>, String>,
    parse: Parser,
}

impl Source for Http<'_> {
    fn name(&self) -> &str {
        self.name
    }

    fn collect(&self, domain: &str) -> Result<Vec<String>, String> {
        (self.parse)(domain, self.endpoint, self.fetch)
    }
}

/// Run the four free sources over `domain`.
///
/// `wildcarded` comes from the caller because the probe needs DNS, which this stage does
/// not own; passing `false` means "no catch-all", which makes live-DNS sources eligible.
pub fn enumerate(
    domain: &str,
    wildcarded: bool,
    fetch: &dyn Fn(&str) -> Result<Vec<u8>, String>,
) -> Result<Discovered, String> {
    // GitHub's code search needs a signed request, so it is not part of this unsigned
    // adapter; the scan pipeline prefetches that one body with its headers and parses it
    // through the same lookup.
    let sources: [Http<'_>; 6] = [
        Http {
            name: "hackertarget",
            endpoint: hackertarget::DEFAULT_ENDPOINT,
            fetch,
            parse: hackertarget::collect,
        },
        Http {
            name: "wayback",
            endpoint: wayback::DEFAULT_ENDPOINT,
            fetch,
            parse: wayback::collect,
        },
        Http {
            name: "anubis",
            endpoint: anubis::DEFAULT_ENDPOINT,
            fetch,
            parse: anubis::collect,
        },
        Http {
            name: "urlscan",
            endpoint: urlscan::DEFAULT_ENDPOINT,
            fetch,
            parse: urlscan::collect,
        },
        Http {
            name: "ct",
            endpoint: jsscan_enum::sources::ct::DEFAULT_ENDPOINT,
            fetch,
            parse: jsscan_enum::sources::ct::collect,
        },
        Http {
            name: "certspotter",
            endpoint: jsscan_enum::sources::certspotter::DEFAULT_ENDPOINT,
            fetch,
            parse: jsscan_enum::sources::certspotter::collect,
        },
    ];

    let refs: Vec<&dyn Source> = sources.iter().map(|source| source as &dyn Source).collect();
    discover(domain, &refs, wildcarded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn responder(url: &str) -> Result<Vec<u8>, String> {
        Ok(if url.contains("hackertarget") {
            b"api.example.com,93.184.216.34\n".to_vec()
        } else if url.contains("cdx") {
            br#"[["original"],["https://wayback.example.com/x"]]"#.to_vec()
        } else if url.contains("anubis") {
            br#"["anubis.example.com"]"#.to_vec()
        } else if url.contains("urlscan") {
            br#"{"results":[{"page":{"domain":"scan.example.com"}}]}"#.to_vec()
        } else if url.contains("crt.sh") {
            br#"[{"name_value":"ct.example.com"}]"#.to_vec()
        } else if url.contains("certspotter") {
            br#"[{"dns_names":["cert.example.com"]}]"#.to_vec()
        } else {
            Vec::new()
        })
    }

    #[test]
    fn every_source_contributes_through_one_fetch() {
        let discovered = enumerate("example.com", false, &responder).expect("enumerate");
        let names: Vec<&str> = discovered
            .names
            .iter()
            .map(|name| name.name.as_str())
            .collect();

        assert!(names.contains(&"api.example.com"));
        assert!(names.contains(&"wayback.example.com"));
        assert!(names.contains(&"anubis.example.com"));
        assert!(names.contains(&"scan.example.com"));
        assert!(names.contains(&"ct.example.com"));
        assert!(names.contains(&"cert.example.com"));
        assert!(
            discovered.source_errors.is_empty(),
            "{:?}",
            discovered.source_errors
        );
    }

    #[test]
    fn a_failing_source_is_reported_and_the_others_still_count() {
        let failing = |url: &str| -> Result<Vec<u8>, String> {
            if url.contains("hackertarget") {
                Err("429".to_string())
            } else {
                responder(url)
            }
        };
        let discovered = enumerate("example.com", false, &failing).expect("enumerate");

        assert_eq!(discovered.source_errors.len(), 1);
        assert_eq!(discovered.source_errors[0].source, "hackertarget");
        assert!(
            !discovered.names.is_empty(),
            "the other three still answered"
        );
    }

    #[test]
    fn an_invalid_domain_is_refused_before_any_request() {
        let called = std::cell::Cell::new(false);
        let counting = |url: &str| -> Result<Vec<u8>, String> {
            called.set(true);
            responder(url)
        };
        assert!(enumerate("not a domain", false, &counting).is_err());
        assert!(!called.get(), "validation happens before the network");
    }
}
