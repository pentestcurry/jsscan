//! Technology hints from a probe response.
//!
//! Ported from `extractTechHints` in `internal/live/live.go`. A hint is a lower-cased
//! token the dashboard shows beside a host; the rules are literal header and body
//! checks, and the order of the checks decides nothing — the seen set dedupes.
//!
//! **A Go bug fixed at cutover.** Go asked `headers.Get("X-Goog-")`, `X-Akamai-`,
//! `X-Kong-` and `X-Vercel-` — exact-name lookups for names no server sends (the
//! real headers carry a suffix, `X-Goog-Request-Id` and friends), so those checks
//! never fired. The Rust port now matches the prefixes, which is what the checks
//! always meant. Recorded as an intentional divergence: with the Go tree gone
//! there is no oracle to preserve a bug against.

use jsscan_signals::Headers;
use serde_json::Value;

/// Detect technologies from the response's headers, body and (for HTTPS) the
/// certificate chain the TLS analyzer recorded.
pub fn extract_tech_hints(headers: &Headers, body: &str, tls_info: Option<&Value>) -> Vec<String> {
    let mut hints: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut add = |hint: &str| {
        let hint = hint.to_lowercase();
        if seen.insert(hint.clone()) {
            hints.push(hint);
        }
    };

    if let Some(server) = headers.get("Server") {
        add(server);
    }
    if let Some(xpb) = headers.get("X-Powered-By") {
        add(xpb);
    }
    if let Some(via) = headers.get("Via") {
        add(via);
    }
    if headers.get("X-Forwarded-For").is_some() {
        add("proxy");
    }

    if headers.get("CF-Ray").is_some() {
        add("cloudflare");
    }
    if headers.get("CF-Cache-Status").is_some() {
        add("cloudflare");
    }

    if headers.get("X-Amz-Cf-Id").is_some() || headers.get("X-Amz-Cf-Pop").is_some() {
        add("aws_cloudfront");
    }
    if headers.get("X-Amz-Request-Id").is_some() {
        add("aws_s3");
    }

    let server = headers.get("Server").unwrap_or_default();
    let server_lower = server.to_lowercase();
    if headers.has_prefix("X-Goog-") || server_lower.starts_with("google") {
        add("google_cloud");
    }
    if headers.get("X-Ms-Request-Id").is_some() || server_lower.starts_with("microsoft") {
        add("azure");
    }
    if headers.get("Fastly-Debug-Digest").is_some()
        || headers
            .get("Via")
            .map(|v| v.to_lowercase().contains("fastly"))
            .unwrap_or(false)
    {
        add("fastly");
    }
    if server_lower.contains("akamai") || headers.has_prefix("X-Akamai-") {
        add("akamai");
    }
    if headers.has_prefix("X-Vercel-") || server_lower.contains("vercel") {
        add("vercel");
    }
    if body.contains("next.js") || body.contains("__NEXT_DATA__") {
        add("nextjs");
    }

    if headers.get("X-Nf-Request-Id").is_some() || server_lower.contains("netlify") {
        add("netlify");
    }
    if headers.get("X-Request-Id").is_some() && server_lower.contains("heroku") {
        add("heroku");
    }
    if headers.has_prefix("X-Kong-") {
        add("kong");
    }

    if server_lower.contains("nginx") {
        add("nginx");
    }
    if server_lower.contains("apache") {
        add("apache");
    }
    if server_lower.contains("iis") {
        add("iis");
    }
    if server_lower.contains("caddy") {
        add("caddy");
    }

    if let Some(xpb) = headers.get("X-Powered-By") {
        if xpb.to_lowercase().contains("php") {
            add("php");
        }
    }
    if server_lower.contains("gunicorn") || server_lower.contains("uvicorn") {
        add("python");
    }
    if server_lower.contains("express") || server_lower.contains("node") {
        add("nodejs");
    }

    let lower_body = body.to_lowercase();
    if lower_body.contains("react") || lower_body.contains("__react") {
        add("react");
    }
    if lower_body.contains("vue") || lower_body.contains("__vue") {
        add("vue");
    }
    if lower_body.contains("ng-") || lower_body.contains("angular") {
        add("angular");
    }
    if lower_body.contains("webpack") {
        add("webpack");
    }

    if let Some(info) = tls_info {
        let Some(certificates) = info.get("certificates").and_then(Value::as_array) else {
            return hints;
        };
        for certificate in certificates {
            if let Some(dns_names) = certificate.get("dns_names").and_then(Value::as_array) {
                for dns_name in dns_names.iter().filter_map(Value::as_str) {
                    if dns_name.contains("cloudfront") {
                        add("aws_cloudfront");
                    }
                    if dns_name.contains("herokuapp") {
                        add("heroku");
                    }
                    if dns_name.contains("netlify") {
                        add("netlify");
                    }
                    if dns_name.contains("vercel") {
                        add("vercel");
                    }
                }
            }
            if let Some(issuer) = certificate.get("issuer").and_then(Value::as_str) {
                if issuer.contains("Let's Encrypt") {
                    add("letsencrypt");
                }
                if issuer.contains("DigiCert") {
                    add("digicert");
                }
            }
        }
    }

    hints
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Headers {
        Headers::from_pairs(
            pairs
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        )
    }

    #[test]
    fn headers_body_and_tls_each_contribute() {
        let head = headers(&[
            ("Server", "nginx/1.24"),
            ("X-Powered-By", "PHP/8.2"),
            ("CF-Ray", "abc"),
            ("Via", "1.1 fastly"),
        ]);
        let hints = extract_tech_hints(&head, "<div id=__NEXT_DATA__>", None);
        // The order is the check order, and a value and its rule are two hints:
        // "nginx/1.24" (Server) then "nginx" (contains), "php/8.2" then "php".
        assert_eq!(
            hints,
            vec![
                "nginx/1.24",
                "php/8.2",
                "1.1 fastly",
                "cloudflare",
                "fastly",
                "nextjs",
                "nginx",
                "php"
            ]
        );
    }

    #[test]
    fn platform_headers_and_body_markers_map_to_their_platform() {
        let head = headers(&[("X-Amz-Cf-Pop", "FRA2"), ("X-Nf-Request-Id", "x")]);
        let hints = extract_tech_hints(&head, "", None);
        assert!(hints.contains(&"aws_cloudfront".to_string()));
        assert!(hints.contains(&"netlify".to_string()));

        let react = extract_tech_hints(&Headers::new(), "react bundle", None);
        assert_eq!(react, vec!["react"]);
        let webpack = extract_tech_hints(&Headers::new(), "webpack chunk", None);
        assert_eq!(webpack, vec!["webpack"]);
    }

    #[test]
    fn suffixed_platform_headers_are_recognised() {
        // Go looked up the exact name "X-Goog-" and matched nothing; the real
        // headers carry a suffix. The prefix check is the point.
        let head = headers(&[
            ("X-Goog-Request-Id", "abc"),
            ("X-Kong-Request-Id", "x"),
            ("X-Akamai-Request-Id", "y"),
            ("X-Vercel-Id", "z"),
        ]);
        let hints = extract_tech_hints(&head, "", None);
        for want in ["google_cloud", "kong", "akamai", "vercel"] {
            assert!(hints.contains(&want.to_string()), "missing {want}: {hints:?}");
        }
    }

    #[test]
    fn server_prefixes_and_certificates_feed_the_hints() {
        let google = headers(&[("Server", "Google Frontend")]);
        assert!(extract_tech_hints(&google, "", None).contains(&"google_cloud".to_string()));

        let azure = headers(&[("Server", "Microsoft-IIS/10")]);
        let hints = extract_tech_hints(&azure, "", None);
        assert!(hints.contains(&"azure".to_string()));
        assert!(hints.contains(&"iis".to_string()));

        let tls = serde_json::json!({
            "certificates": [{
                "dns_names": ["d999.cloudfront.net"],
                "issuer": "CN=R3,O=Let's Encrypt,C=US"
            }]
        });
        let hints = extract_tech_hints(&Headers::new(), "", Some(&tls));
        assert!(hints.contains(&"aws_cloudfront".to_string()));
        assert!(hints.contains(&"letsencrypt".to_string()));
    }

    #[test]
    fn a_hint_is_added_once_no_matter_how_many_checks_name_it() {
        let head = headers(&[("Server", "nginx")]);
        let hints = extract_tech_hints(&head, "the nginx body", None);
        assert_eq!(
            hints.iter().filter(|hint| *hint == "nginx").count(),
            1,
            "seen set dedupes"
        );
    }
}
