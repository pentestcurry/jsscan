//! Webpack and Vite chunk discovery.
//!
//! Ported from `extractWebpackChunks`/`extractViteChunks` in `internal/crawl/extract_params.go`.
//! A bundle's runtime names the files it loads lazily; those chunks are where an
//! application's feature code lives, and a crawl that stops at the entry bundle never sees
//! the API calls inside them.
//!
//! Two shapes are read:
//!
//! - **The chunk manifest** — `{123: "static/js/123.abc.js"}` — a literal path, resolved
//!   against the bundle.
//! - **The chunk map** — a name map, a hash map and a prefix/suffix template. This is
//!   webpack's own runtime, and the URL is assembled from the three.
//!
//! A `__webpack_require__.e(5)` call names a chunk id with no resolvable path. It is
//! returned as `webpack-chunk:5` so the caller can count it and knows it was seen — a
//! placeholder is honest, a guessed URL is not.

use std::collections::BTreeMap;

/// What webpack's runtime states about its chunk URLs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChunkMap {
    pub names: BTreeMap<String, String>,
    pub hashes: BTreeMap<String, String>,
    pub prefix: String,
    pub suffix: String,
}

/// Every chunk URL a bundle names, resolved against it.
pub fn extract_webpack_chunks(body: &str, base_url: &str) -> Vec<String> {
    let mut chunks = Vec::new();
    if let Some(map) = parse_chunk_map(body) {
        if !map.hashes.is_empty() {
            for (id, hash) in &map.hashes {
                let name = map.names.get(id).map(String::as_str).unwrap_or(id);
                let path = format!("{}{}.{}{}", map.prefix, name, hash, map.suffix);
                chunks.push(resolve(base_url, &path));
            }
            return chunks;
        }
    }

    for captures in regex(r#"(\d+)\s*:\s*"([^"]+\.js)""#).captures_iter(body) {
        chunks.push(resolve(base_url, &captures[2]));
    }
    for captures in regex(r"__webpack_require__\.[ef]\s*\(\s*(\d+)\s*\)").captures_iter(body) {
        chunks.push(format!("webpack-chunk:{}", &captures[1]));
    }
    chunks
}

/// Asset and dynamic-import paths a Vite bundle names.
pub fn extract_vite_chunks(body: &str, base_url: &str) -> Vec<String> {
    let mut chunks = Vec::new();
    for captures in regex(r#"["'](/assets/[^"']+\.js)["']"#).captures_iter(body) {
        chunks.push(resolve(base_url, &captures[1]));
    }
    for captures in regex(r#"import\s*\(\s*["']([^"']+\.js)["']\s*\)"#).captures_iter(body) {
        chunks.push(resolve(base_url, &captures[1]));
    }
    chunks
}

/// Read the name map, hash map and URL template out of a webpack runtime.
pub fn parse_chunk_map(body: &str) -> Option<ChunkMap> {
    let mut map = ChunkMap::default();

    // var chunkNameMap = {0:"admin",1:"dashboard"};
    for captures in regex(r#"var\s+(\w+)\s*=\s*\{([^}]+)\}"#).captures_iter(body) {
        let variable = &captures[1];
        let entries = &captures[2];
        let lower = variable.to_lowercase();
        let target = if lower.contains("name") {
            &mut map.names
        } else if lower.contains("hash") {
            &mut map.hashes
        } else {
            continue;
        };
        for entry in regex(r#"(\w+)\s*:\s*"([^"]*)""#).captures_iter(entries) {
            target.insert(entry[1].to_string(), entry[2].to_string());
        }
    }

    // return "static/js/" + chunkNameMap[chunkId] + "." + chunkHashMap[chunkId] + ".chunk.js";
    if let Some(captures) = regex(r#""([^"]*/)""#).captures_iter(body).last() {
        map.prefix = captures[1].to_string();
    }
    for captures in regex(r#""(\.[^"]*\.js)""#).captures_iter(body) {
        map.suffix = captures[1].to_string();
    }
    if map.suffix.starts_with(&map.prefix) {
        map.suffix = map.suffix.trim_start_matches(&map.prefix).to_string();
    }

    if map.hashes.is_empty() {
        return None;
    }
    Some(map)
}

fn clamp(base: &url::Url, text: &str) -> Option<String> {
    let joined = base.join(text).ok()?;
    if joined.scheme() == "http" || joined.scheme() == "https" {
        Some(joined.to_string())
    } else {
        None
    }
}

fn resolve(base_url: &str, text: &str) -> String {
    match url::Url::parse(base_url) {
        Ok(base) => clamp(&base, text).unwrap_or_default(),
        Err(_) => String::new(),
    }
}

#[allow(clippy::expect_used)]
fn regex(pattern: &str) -> regex::Regex {
    regex::Regex::new(pattern).expect("chunk pattern")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manifest_entry_resolves_against_the_bundle() {
        let body = r#"self.webpackChunkwebpack=[{123:"static/js/123.abc.js"}]"#;
        // A relative manifest path resolves against the bundle's directory, as a browser
        // would resolve it, so the base here is the bundle itself.
        let chunks = extract_webpack_chunks(body, "https://a.test/app.js");
        assert!(chunks.contains(&"https://a.test/static/js/123.abc.js".to_string()));
    }

    #[test]
    fn a_chunk_map_assembles_name_hash_and_suffix() {
        let body = r#"
            var chunkNameMap = {0:"admin",1:"dashboard"};
            var chunkHashMap = {0:"a1b2c3",1:"d4e5f6"};
            return "static/js/" + chunkNameMap[c] + "." + chunkHashMap[c] + ".chunk.js";
        "#;
        let chunks = extract_webpack_chunks(body, "https://a.test/app.js");
        assert!(
            chunks.contains(&"https://a.test/static/js/admin.a1b2c3.chunk.js".to_string()),
            "{chunks:?}"
        );
        assert!(
            chunks.contains(&"https://a.test/static/js/dashboard.d4e5f6.chunk.js".to_string()),
            "{chunks:?}"
        );
    }

    #[test]
    fn an_unresolvable_chunk_id_is_a_placeholder_not_a_guess() {
        let body = r#"__webpack_require__.e(5);"#;
        let chunks = extract_webpack_chunks(body, "https://a.test/app.js");
        assert_eq!(chunks, vec!["webpack-chunk:5".to_string()]);
    }

    #[test]
    fn vite_assets_and_dynamic_imports_are_both_found() {
        let body = r#"const a="/assets/index-abc.js"; import("/assets/lazy-def.js");"#;
        let chunks = extract_vite_chunks(body, "https://a.test/");
        assert!(chunks.contains(&"https://a.test/assets/index-abc.js".to_string()));
        assert!(chunks.contains(&"https://a.test/assets/lazy-def.js".to_string()));
    }
}
