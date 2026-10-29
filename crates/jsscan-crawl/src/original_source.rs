//! Source-map attribution: which URL a map's source name belongs to.
//!
//! Two different questions, kept apart on purpose:
//!
//! - **Attribution** (`original_source_url`) is what a finding cites. It must never point
//!   off the target: a bundler that names `https://cdn.example/x.ts` produced code that
//!   came from somewhere else, and attributing our finding there would claim a file we
//!   never read.
//! - **Reachability** (`reachable_source_url`) is what the crawl may request. A bundler
//!   scheme (`webpack://app/./src/api.ts`) names a *project-relative* path, so it is
//!   rooted at the map's host; a runtime scheme (`node:`, `ng:`) names no file a site
//!   serves, and guessing would be a request to nowhere.
//!
//! Both fall back to the map's own URL, because the bytes did travel there.
//!
//! Ported from `internal/crawl/original_source.go`; `cap_source_names` keeps the Go
//! bounds (256 bytes, 5,000 names) because the table's primary key dedupes across maps.

use url::Url;

use crate::normalize::same_host;

/// Largest number of names persisted for one map.
pub const MAX_SOURCE_NAMES: usize = 5000;
/// Longest name kept, in bytes.
const MAX_NAME_BYTES: usize = 256;

/// The URL a finding should cite for `name`.
pub fn original_source_url(map_url: &str, name: &str) -> String {
    if name.is_empty() {
        return map_url.to_string();
    }

    let mut path = name.to_string();

    if let Ok(parsed) = Url::parse(name) {
        if parsed.host().is_some() {
            // An absolute URL: same host is fine, another host never is.
            if parsed.scheme() == "http" || parsed.scheme() == "https" {
                return if same_host(map_url, name) {
                    name.to_string()
                } else {
                    map_url.to_string()
                };
            }
            // A bundler's own scheme: the namespace is the bundle's, not a host.
            let rest = match name.split_once("://") {
                Some((_, rest)) => rest,
                None => return map_url.to_string(),
            };
            match rest.find('/') {
                Some(index) => path = rest[index + 1..].to_string(),
                None => return map_url.to_string(),
            }
        }
    }

    let path = path.strip_prefix("./").unwrap_or(&path);
    let resolved = resolve(map_url, path);
    if resolved.is_empty() || !same_host(map_url, &resolved) {
        return map_url.to_string();
    }
    resolved
}

/// The URL the crawl may fetch for a source-map entry, or empty for none.
pub fn reachable_source_url(map_url: &str, src: &str) -> String {
    if src.starts_with("http://") || src.starts_with("https://") {
        return original_source_url(map_url, src);
    }
    if !src.contains("://") {
        return original_source_url(map_url, src);
    }
    // A bundler scheme names a project-relative path; a runtime scheme does not name a
    // file the site serves.
    if !src.starts_with("webpack://") && !src.starts_with("vite://") {
        return String::new();
    }

    let rest = match src.split_once("://") {
        Some((_, rest)) => rest,
        None => return String::new(),
    };
    let path = match rest.find('/') {
        Some(index) => rest[index + 1..].to_string(),
        None => return String::new(),
    };
    let path = path.strip_prefix("./").unwrap_or(&path).to_string();
    if path.is_empty() {
        return String::new();
    }
    let path = if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    };

    let resolved = resolve(map_url, &path);
    if resolved.is_empty() || !same_host(map_url, &resolved) {
        return String::new();
    }
    resolved
}

/// Trim, de-duplicate and bound a map's names list.
pub fn cap_source_names(names: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(names.len());
    let mut seen = std::collections::HashSet::new();
    for name in names {
        let name = name.trim();
        if name.is_empty() || name.len() > MAX_NAME_BYTES {
            continue;
        }
        if !seen.insert(name.to_string()) {
            continue;
        }
        out.push(name.to_string());
        if out.len() >= MAX_SOURCE_NAMES {
            break;
        }
    }
    out
}

/// Resolve against the map's URL; empty when the base does not parse.
fn resolve(base: &str, path: &str) -> String {
    match Url::parse(base) {
        Ok(base) => base
            .join(path)
            .map(|url| url.to_string())
            .unwrap_or_default(),
        Err(_) => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAP: &str = "https://a.test/static/js/app.js.map";

    #[test]
    fn a_relative_name_resolves_against_the_map() {
        assert_eq!(
            original_source_url(MAP, "../src/api/client.ts"),
            "https://a.test/static/src/api/client.ts"
        );
        assert_eq!(
            original_source_url(MAP, "./src/main.ts"),
            "https://a.test/static/js/src/main.ts"
        );
    }

    #[test]
    fn an_absolute_path_keeps_the_maps_host() {
        assert_eq!(
            original_source_url(MAP, "/src/main.ts"),
            "https://a.test/src/main.ts"
        );
    }

    #[test]
    fn a_bundler_scheme_keeps_its_path() {
        assert_eq!(
            original_source_url(MAP, "webpack://app/./src/api/client.ts"),
            "https://a.test/static/js/src/api/client.ts"
        );
    }

    #[test]
    fn another_host_falls_back_to_the_map() {
        assert_eq!(original_source_url(MAP, "https://cdn.other/x.ts"), MAP);
    }

    #[test]
    fn an_empty_name_is_the_map() {
        assert_eq!(original_source_url(MAP, ""), MAP);
    }

    #[test]
    fn only_bundler_schemes_are_reachable() {
        assert_eq!(
            reachable_source_url(MAP, "webpack://app/./src/api.ts"),
            "https://a.test/src/api.ts",
            "a bundler path is rooted at the map's host"
        );
        assert_eq!(
            reachable_source_url(MAP, "vite://app/src/x.ts"),
            "https://a.test/src/x.ts"
        );
        // `node:internal/fs` carries no `://`, so it is treated as a relative path and
        // resolves off-host — the same answer Go gives. The Go comment claims runtime
        // schemes are never fetched, but the code only special-cases names that contain
        // `://`; reproducing the code, not the comment, is the point of the port.
        assert_eq!(reachable_source_url(MAP, "node:internal/fs"), MAP);
        assert_eq!(reachable_source_url(MAP, "ng:///app/x.ts"), "");
    }

    #[test]
    fn reachable_never_leaves_the_host() {
        assert_eq!(reachable_source_url(MAP, "https://cdn.other/x.ts"), MAP);
    }

    #[test]
    fn names_are_trimmed_deduped_and_bounded() {
        let names = vec![
            "  a.ts  ".to_string(),
            "a.ts".to_string(),
            "".to_string(),
            "b.ts".to_string(),
            "x".repeat(257),
        ];
        assert_eq!(cap_source_names(&names), vec!["a.ts", "b.ts"]);
    }

    #[test]
    fn the_name_cap_is_exact() {
        let names: Vec<String> = (0..MAX_SOURCE_NAMES + 50)
            .map(|index| format!("f{index}.ts"))
            .collect();
        assert_eq!(cap_source_names(&names).len(), MAX_SOURCE_NAMES);
    }
}
