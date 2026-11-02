//! Next.js/Nuxt manifests: route candidates and chunk URLs.
//!
//! Ported from `internal/crawl/nextjs.go`. The manifest markers gate everything below
//! them: `_buildManifest`, `_ssgManifest` and `static/chunks/pages/` are distinctive
//! enough that an ordinary bundle never trips them, and without the gate an object key
//! that happens to look like a path would be recorded as a route.
//!
//! Hydration payloads are a separate reader: `<script id="__NEXT_DATA__">` and
//! `window.__NEXT_DATA__ = {...}` carry `"page"` and `"path"` values, which enter the
//! verification queue as unverified route candidates. Hydration declares them; the
//! server confirms them.

use jsscan_jsparse::routes::RouteCandidate;

const MANIFEST_MARKERS: [&str; 3] = ["_buildManifest", "_ssgManifest", "static/chunks/pages/"];

/// Routes named by a Next.js client manifest.
#[allow(clippy::expect_used)]
pub fn extract_manifest_routes(js: &str, source_url: &str) -> Vec<RouteCandidate> {
    if !MANIFEST_MARKERS.iter().any(|marker| js.contains(marker)) {
        return Vec::new();
    }
    let source = crate::normalize::host_of(source_url);
    if source.is_empty() {
        return Vec::new();
    }

    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<RouteCandidate> = Vec::new();
    let mut add = |route: &str| {
        let route = route.trim();
        let route = route.split('?').next().unwrap_or("");
        let route = route.split('#').next().unwrap_or("");
        if route.is_empty() || route == "/" || !route.starts_with('/') {
            return;
        }
        if route.len() > 150 || route.chars().any(|ch| "\"'<>(){} ".contains(ch)) {
            return;
        }
        if out.len() >= 200 || !seen.insert(route.to_string()) {
            return;
        }
        out.push(RouteCandidate {
            host: source.clone(),
            url: route.to_string(),
            kind: "route",
            source: source_url.to_string(),
            method: String::new(),
            candidate_type: "nextjs-manifest".to_string(),
            unverified: true,
        });
    };

    let key_re = regex::Regex::new(r#"["'](/[A-Za-z0-9/_\[\]*.-]{1,120})["']\s*:"#).expect("key");
    for captures in key_re.captures_iter(js).take(200) {
        add(&captures[1]);
    }
    let page_chunk_re =
        regex::Regex::new(r#"["']static/chunks/pages/([A-Za-z0-9/_-]{1,120})[^"']*\.js["']"#)
            .expect("page chunk");
    for captures in page_chunk_re.captures_iter(js).take(200) {
        let path = captures[1].trim_end_matches("/index");
        add(&format!("/{path}"));
    }
    let ssg_re =
        regex::Regex::new(r#"["'](/[A-Za-z0-9/_\[\]*.-]{1,120})["']\s*:\s*(?:true|false)"#)
            .expect("ssg");
    for captures in ssg_re.captures_iter(js).take(200) {
        add(&captures[1]);
    }
    out
}

/// Chunk JS files a manifest references, resolved against the page that served it.
#[allow(clippy::expect_used)]
pub fn extract_chunk_urls(js: &str, base_url: &str) -> Vec<String> {
    if !js.contains("_next/static/") {
        return Vec::new();
    }
    let base = match url::Url::parse(base_url) {
        Ok(base) => base,
        Err(_) => return Vec::new(),
    };
    let chunk_re = regex::Regex::new(
        r#"["']((?:/[A-Za-z0-9._/-]{0,120})?_next/static/[A-Za-z0-9._/-]{1,150}\.js)["']"#,
    )
    .expect("chunk");
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for captures in chunk_re.captures_iter(js).take(100) {
        let Some(resolved) = crate::html::resolve_ref(&base, &captures[1]) else {
            continue;
        };
        if seen.insert(resolved.clone()) {
            out.push(resolved);
        }
        if out.len() >= 100 {
            break;
        }
    }
    out
}

/// Inline SSR payload blobs, at most three, each capped at 128 KiB.
pub fn extract_hydration_json(body: &str) -> Vec<String> {
    let patterns = [
        r#"(?s)<script[^>]*id="__NEXT_DATA__"[^>]*>(.{10,}?)/script"#,
        r#"(?s)window\.__NEXT_DATA__\s*=\s*(\{.{10,}?\})\s*[;<\n]"#,
        r#"(?s)window\.__NUXT__\s*=\s*(\{.{10,}?\})\s*[;<\n]"#,
    ];
    let mut blobs = Vec::new();
    for pattern in patterns {
        let Ok(matcher) = regex::Regex::new(pattern) else {
            continue;
        };
        for captures in matcher.captures_iter(body).take(3) {
            let mut blob = captures[1].trim().to_string();
            if blob.len() > 128 * 1024 {
                blob.truncate(128 * 1024);
            }
            blobs.push(blob);
            if blobs.len() >= 3 {
                return blobs;
            }
        }
    }
    blobs
}

/// Concrete routes a hydration payload declares.
pub fn hydration_routes(blob: &str, source_url: &str) -> Vec<RouteCandidate> {
    let source = crate::normalize::host_of(source_url);
    if source.is_empty() {
        return Vec::new();
    }
    let patterns = [
        r#""page"\s*:\s*"(/[A-Za-z0-9/_.\[\]-]{1,100})""#,
        r#""path"\s*:\s*"(/[A-Za-z0-9/_.\[\]-]{1,100})""#,
    ];
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for pattern in patterns {
        let Ok(matcher) = regex::Regex::new(pattern) else {
            continue;
        };
        for captures in matcher.captures_iter(blob).take(100) {
            let route = captures[1].trim();
            if route.is_empty()
                || route == "/"
                || route.chars().any(|ch| "\"'<>(){} ".contains(ch))
                || !seen.insert(route.to_string())
            {
                continue;
            }
            out.push(RouteCandidate {
                host: source.clone(),
                url: route.to_string(),
                kind: "route",
                source: source_url.to_string(),
                method: String::new(),
                candidate_type: "hydration".to_string(),
                unverified: true,
            });
            if out.len() >= 100 {
                return out;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ordinary_bundle_is_not_a_manifest() {
        let js = r#"const routes = {"/dashboard": 1}; fetch("/api/orders");"#;
        assert!(extract_manifest_routes(js, "https://a.test/app.js").is_empty());
    }

    #[test]
    fn manifest_keys_and_page_chunks_become_routes() {
        let js = r#"
            self.__BUILD_MANIFEST={"/dashboard":["static/chunks/pages/dashboard-1.js"],
            "/users/[id]":["static/chunks/pages/users/[id]-2.js"]};
            self.__SSG_MANIFEST={"/posts/page-1":true};
        "#;
        let routes = extract_manifest_routes(js, "https://a.test/_next/static/chunks/main.js");
        let urls: Vec<&str> = routes.iter().map(|route| route.url.as_str()).collect();
        assert!(urls.contains(&"/dashboard"));
        assert!(urls.contains(&"/users/[id]"));
        assert!(urls.contains(&"/posts/page-1"));
        assert!(
            urls.contains(&"/users/[id]"),
            "chunk path also yields a route"
        );
        assert_eq!(routes[0].candidate_type, "nextjs-manifest");
        assert!(routes[0].unverified);
    }

    #[test]
    fn chunk_urls_resolve_against_the_serving_page() {
        let js = r#"p="/_next/static/chunks/pages/index-abc.js";"#;
        let urls = extract_chunk_urls(js, "https://a.test/_next/static/chunks/main.js");
        assert_eq!(
            urls,
            vec!["https://a.test/_next/static/chunks/pages/index-abc.js"]
        );
    }

    #[test]
    fn hydration_payloads_yield_page_and_path_routes() {
        let blob = r#"{"props":{},"page":"/dashboard","query":{}}"#;
        let routes = hydration_routes(blob, "https://a.test/");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].url, "/dashboard");
        assert_eq!(routes[0].candidate_type, "hydration");
    }

    #[test]
    fn a_hydration_blob_is_bounded_and_extracted_from_the_page() {
        let body = r#"<html><script id="__NEXT_DATA__" type="application/json">{"page":"/x","props":{}}</script></html>"#;
        let blobs = extract_hydration_json(body);
        assert_eq!(blobs.len(), 1);
        assert!(blobs[0].contains("\"page\":\"/x\""));
    }
}
