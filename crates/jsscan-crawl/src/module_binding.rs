//! One-hop module bindings: which exported symbol an importer actually uses.
//!
//! Ported from `internal/crawl/module_binding.go`. This is a binding, not taint analysis —
//! the question is "which original symbol does this importer use", and the answer is a fact
//! the bundle states.
//!
//! The binding is read from the code the crawl already analyses, including the original
//! sources a source map carries: those are unminified, so `import` and `export` are visible
//! there where the bundle has `a`, `b`, `c`.
//!
//! Only same-host, relative (or same-host absolute) imports resolve: a package name is not a
//! module the crawl fetched. A source's extension is not stated by the import, so the
//! `index`-style candidates are tried after the literal path.

use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleExport {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleImport {
    pub from: String,
    /// Exported names requested; `default` for a default import.
    pub imported: Vec<String>,
    pub star: bool,
    /// `const ns = require("…")`
    pub whole: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleBinding {
    pub source_url: String,
    pub module_id: String,
    pub exported_symbol: String,
    pub ref_url: String,
}

const MAX_MODULE_SYMBOLS: usize = 500;

#[allow(clippy::expect_used)]
fn re(pattern: &str) -> regex::Regex {
    regex::Regex::new(pattern).expect("module binding pattern")
}

/// Read the exports and imports a module states.
pub fn extract(body: &[u8]) -> (Vec<ModuleExport>, Vec<ModuleImport>) {
    let text = String::from_utf8_lossy(body);
    let mut exports: Vec<ModuleExport> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut add = |name: &str, value: &str| {
        let name = name.trim();
        if name.is_empty() || !is_ident_name(name) || seen.contains(name) {
            return;
        }
        if exports.len() >= MAX_MODULE_SYMBOLS {
            return;
        }
        seen.insert(name.to_string());
        exports.push(ModuleExport {
            name: name.to_string(),
            value: value.to_string(),
        });
    };

    let mut add_pattern = |pattern: &str| {
        for captures in re(pattern).captures_iter(&text) {
            add(&captures[1], "");
        }
    };
    add_pattern(r"(?m)export\s+(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)");
    add_pattern(r"(?m)export\s+(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)");
    add_pattern(r"(?m)export\s+class\s+([A-Za-z_$][A-Za-z0-9_$]*)");

    let export_list = re(r"(?m)export\s*\{([^}]{0,800})\}");
    for captures in export_list.captures_iter(&text) {
        for name in parse_export_list(&captures[1]) {
            add(&name, "");
        }
    }

    if re(r"(?m)\bexport\s+default\b").is_match(&text) {
        add("default", "");
    }

    let module_exports_obj = re(r"(?m)module\s*\.\s*exports\s*=\s*\{([^}]{0,800})\}");
    for captures in module_exports_obj.captures_iter(&text) {
        for name in parse_object_keys(&captures[1]) {
            add(&name, "");
        }
    }

    let exports_member =
        re(r"(?m)(?:module\s*\.\s*)?exports\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=");
    for captures in exports_member.captures_iter(&text) {
        add(&captures[1], "");
    }

    let define_property =
        re(r#"(?m)Object\s*\.\s*defineProperty\s*\(\s*exports\s*,\s*["']([^"']+)["']"#);
    for captures in define_property.captures_iter(&text) {
        add(&captures[1], "");
    }

    let webpack_define =
        re(r"(?m)__webpack_require__\s*\.\s*d\s*\(\s*[^,]{1,200},\s*\{([^}]{0,800})\}");
    for captures in webpack_define.captures_iter(&text) {
        for name in parse_object_keys(&captures[1]) {
            add(&name, "");
        }
    }

    let export_literal = re(
        r#"(?m)export\s+(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*["']([^"'\n]{0,300})["']"#,
    );
    for captures in export_literal.captures_iter(&text) {
        let name = &captures[1];
        let value = &captures[2];
        if let Some(entry) = exports.iter_mut().find(|entry| entry.name == name) {
            entry.value = value.to_string();
        }
    }

    let mut imports: Vec<ModuleImport> = Vec::new();
    let mut add_import = |from: &str, names: Vec<String>, star: bool, whole: bool| {
        let from = from.trim();
        if from.is_empty() || imports.len() >= MAX_MODULE_SYMBOLS {
            return;
        }
        imports.push(ModuleImport {
            from: from.to_string(),
            imported: names,
            star,
            whole,
        });
    };

    for captures in
        re(r#"(?m)import\s*\{([^}]{0,800})\}\s*from\s*["']([^"']+)["']"#).captures_iter(&text)
    {
        add_import(&captures[2], parse_import_list(&captures[1]), false, false);
    }
    for captures in re(
        r#"(?m)import\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:,\s*\{[^}]{0,800}\})?\s*from\s*["']([^"']+)["']"#,
    )
    .captures_iter(&text)
    {
        add_import(&captures[2], vec!["default".to_string()], false, false);
    }
    for captures in
        re(r#"(?m)import\s*\*\s*as\s+[A-Za-z_$][A-Za-z0-9_$]*\s*from\s*["']([^"']+)["']"#)
            .captures_iter(&text)
    {
        add_import(&captures[1], Vec::new(), true, false);
    }
    for captures in re(
        r#"(?m)(?:const|let|var)\s*\{([^}]{0,800})\}\s*=\s*require\s*\(\s*["']([^"']+)["']\s*\)"#,
    )
    .captures_iter(&text)
    {
        add_import(&captures[2], parse_import_list(&captures[1]), false, false);
    }
    for captures in re(
        r#"(?m)(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*require\s*\(\s*["']([^"']+)["']\s*\)"#,
    )
    .captures_iter(&text)
    {
        add_import(&captures[1], Vec::new(), false, true);
    }
    for captures in
        re(r#"(?m)require\s*\(\s*["']([^"']+)["']\s*\)\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)"#)
            .captures_iter(&text)
    {
        add_import(&captures[1], vec![captures[2].to_string()], false, false);
    }

    exports.sort_by(|left, right| left.name.cmp(&right.name));
    (exports, imports)
}

fn is_ident_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first == '_' || first == '$' || first.is_ascii_alphabetic()) {
        return false;
    }
    chars.all(|ch| ch == '_' || ch == '$' || ch.is_ascii_alphanumeric())
}

/// `a, b as c, default as d` → a, c, d (the name the module exports).
fn parse_export_list(list: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in list.split(',') {
        let mut part = part.trim();
        if part.is_empty() {
            continue;
        }
        part = part.strip_prefix("type ").unwrap_or(part);
        if let Some(position) = part.find(" as ") {
            part = part[position + 4..].trim();
        }
        let part = part.trim_matches(|ch| ch == '"' || ch == '\'');
        if is_ident_name(part) {
            out.push(part.to_string());
        }
    }
    out
}

/// `a, b as c, default as d` → a, b, default (the target module's names).
fn parse_import_list(list: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in list.split(',') {
        let mut part = part.trim();
        if part.is_empty() {
            continue;
        }
        part = part.strip_prefix("type ").unwrap_or(part);
        if let Some(position) = part.find(':') {
            part = &part[..position];
        }
        if let Some(position) = part.find(" as ") {
            part = &part[..position];
        }
        let part = part.trim_matches(|ch| ch == '"' || ch == '\'');
        if is_ident_name(part) {
            out.push(part.to_string());
        }
    }
    out
}

/// `{a: 1, "b": 2, c}` → a, b, c.
fn parse_object_keys(list: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in list.split(',') {
        let mut part = part.trim();
        if let Some(position) = part.find(':') {
            part = &part[..position];
        }
        let part = part.trim().trim_matches(|ch| ch == '"' || ch == '\'');
        if is_ident_name(part) {
            out.push(part.to_string());
        }
    }
    out
}

/// Join the exports and imports of the modules a crawl saw.
pub fn resolve(
    exports: &HashMap<String, Vec<ModuleExport>>,
    imports: &HashMap<String, Vec<ModuleImport>>,
) -> Vec<ModuleBinding> {
    let mut names_by_key: HashMap<String, HashSet<String>> = HashMap::new();
    let mut url_by_key: HashMap<String, String> = HashMap::new();
    for (source_url, entries) in exports {
        let key = module_key(source_url);
        url_by_key
            .entry(key.clone())
            .or_insert_with(|| source_url.clone());
        let set = names_by_key.entry(key).or_default();
        for entry in entries {
            if !entry.name.is_empty() {
                set.insert(entry.name.clone());
            }
        }
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for (ref_url, entries) in imports {
        for import in entries {
            let Some(target) = resolve_import_url(ref_url, &import.from) else {
                continue;
            };
            let Some((module_url, names)) = lookup_module(&names_by_key, &url_by_key, &target)
            else {
                continue;
            };
            let mut add = |symbol: &str| {
                let key = format!("{}\u{0}{symbol}\u{0}{ref_url}", module_key(&module_url));
                if !seen.insert(key) {
                    return;
                }
                out.push(ModuleBinding {
                    source_url: module_url.clone(),
                    module_id: module_key(&module_url),
                    exported_symbol: symbol.to_string(),
                    ref_url: ref_url.clone(),
                });
            };
            if import.star || import.whole {
                let sorted: BTreeSet<&String> = names.iter().collect();
                for name in sorted {
                    add(name);
                }
                continue;
            }
            for name in &import.imported {
                if names.contains(name) {
                    add(name);
                }
            }
        }
    }

    out.sort_by(|left, right| {
        left.source_url
            .cmp(&right.source_url)
            .then(left.exported_symbol.cmp(&right.exported_symbol))
            .then(left.ref_url.cmp(&right.ref_url))
    });
    out
}

fn lookup_module(
    names_by_key: &HashMap<String, HashSet<String>>,
    url_by_key: &HashMap<String, String>,
    target: &str,
) -> Option<(String, HashSet<String>)> {
    for candidate in import_candidates(&module_key(target)) {
        if let Some(set) = names_by_key.get(&candidate) {
            if !set.is_empty() {
                return Some((url_by_key.get(&candidate)?.clone(), set.clone()));
            }
        }
    }
    None
}

fn import_candidates(key: &str) -> Vec<String> {
    let mut out = vec![key.to_string()];
    for extension in [".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs"] {
        out.push(format!("{key}{extension}"));
    }
    for extension in [".js", ".ts", ".tsx"] {
        out.push(format!("{key}/index{extension}"));
    }
    out
}

/// Resolve a module specifier against the importer.
///
/// A bare package name, a non-http scheme, a cross-host target and an empty result are not
/// bindings.
fn resolve_import_url(importer_url: &str, from: &str) -> Option<String> {
    let from = from.trim();
    if from.is_empty() {
        return None;
    }
    if let Ok(parsed) = url::Url::parse(from) {
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return None;
        }
        if !same_host(importer_url, from) {
            return None;
        }
        return Some(strip_query_fragment(from));
    }
    if !from.starts_with('.') && !from.starts_with('/') {
        return None;
    }
    let base = url::Url::parse(importer_url).ok()?;
    let resolved = crate::html::resolve_ref(&base, from)?;
    if !same_host(importer_url, &resolved) {
        return None;
    }
    Some(strip_query_fragment(&resolved))
}

fn same_host(left: &str, right: &str) -> bool {
    let host = |raw: &str| -> Option<String> {
        url::Url::parse(raw)
            .ok()
            .and_then(|parsed| parsed.host_str().map(|host| host.to_lowercase()))
    };
    match (host(left), host(right)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

fn strip_query_fragment(raw: &str) -> String {
    let Ok(mut parsed) = url::Url::parse(raw) else {
        return raw.to_string();
    };
    parsed.set_query(None);
    parsed.set_fragment(None);
    parsed.to_string()
}

/// The identity a binding is stored under: scheme, lowercase host and path, without a
/// query, fragment or trailing slash.
fn module_key(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut parsed) => {
            let scheme = parsed.scheme().to_lowercase();
            let host = parsed.host_str().unwrap_or("").to_lowercase();
            let path = parsed.path().trim_end_matches('/').to_string();
            let port = parsed
                .port()
                .map(|port| format!(":{port}"))
                .unwrap_or_default();
            parsed.set_query(None);
            parsed.set_fragment(None);
            format!("{scheme}://{host}{port}{path}")
        }
        Err(_) => raw.trim_end_matches('/').to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_and_imports_are_read_from_the_module() {
        let body = br#"
            export const apiKey = "sk-live-abc";
            export function login() {}
            export class Client {}
            export { helper, other as alias };
            import { login, helper } from "./auth.js";
            import React from "react";
            import * as utils from "../utils";
        "#;
        let (exports, imports) = extract(body);
        let names: Vec<&str> = exports.iter().map(|entry| entry.name.as_str()).collect();
        for wanted in ["apiKey", "login", "Client", "helper", "alias"] {
            assert!(names.contains(&wanted), "{wanted} missed in {names:?}");
        }
        // Exports are sorted by name, as Go sorts them.
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);

        let froms: Vec<&str> = imports.iter().map(|entry| entry.from.as_str()).collect();
        assert!(froms.contains(&"./auth.js"));
        assert!(froms.contains(&"react"));
        assert!(froms.contains(&"../utils"));

        // A default import requests the target's "default".
        let react = imports
            .iter()
            .find(|entry| entry.from == "react")
            .expect("react import");
        assert_eq!(react.imported, vec!["default".to_string()]);

        let star = imports
            .iter()
            .find(|entry| entry.from == "../utils")
            .expect("star import");
        assert!(star.star);
    }

    #[test]
    fn a_same_host_import_binds_to_the_exported_symbol() {
        let mut exports = HashMap::new();
        exports.insert(
            "https://a.test/src/auth.js".to_string(),
            vec![ModuleExport {
                name: "login".into(),
                value: String::new(),
            }],
        );
        let mut imports = HashMap::new();
        imports.insert(
            "https://a.test/src/app.js".to_string(),
            vec![ModuleImport {
                from: "./auth.js".into(),
                imported: vec!["login".into()],
                star: false,
                whole: false,
            }],
        );
        let bindings = resolve(&exports, &imports);
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].exported_symbol, "login");
        assert_eq!(bindings[0].ref_url, "https://a.test/src/app.js");
        assert_eq!(bindings[0].module_id, "https://a.test/src/auth.js");
    }

    #[test]
    fn an_extensionless_import_finds_the_module_file() {
        let mut exports = HashMap::new();
        exports.insert(
            "https://a.test/src/auth.ts".to_string(),
            vec![ModuleExport {
                name: "login".into(),
                value: String::new(),
            }],
        );
        let mut imports = HashMap::new();
        imports.insert(
            "https://a.test/src/app.js".to_string(),
            vec![ModuleImport {
                from: "./auth".into(),
                imported: vec!["login".into()],
                star: false,
                whole: false,
            }],
        );
        assert_eq!(resolve(&exports, &imports).len(), 1);
    }

    #[test]
    fn a_package_name_is_not_a_module_the_crawl_fetched() {
        let mut imports = HashMap::new();
        imports.insert(
            "https://a.test/app.js".to_string(),
            vec![ModuleImport {
                from: "lodash".into(),
                imported: vec!["map".into()],
                star: false,
                whole: false,
            }],
        );
        assert!(resolve(&HashMap::new(), &imports).is_empty());
    }

    #[test]
    fn a_cross_host_import_is_not_a_binding() {
        let mut exports = HashMap::new();
        exports.insert(
            "https://cdn.other.test/lib.js".to_string(),
            vec![ModuleExport {
                name: "x".into(),
                value: String::new(),
            }],
        );
        let mut imports = HashMap::new();
        imports.insert(
            "https://a.test/app.js".to_string(),
            vec![ModuleImport {
                from: "https://cdn.other.test/lib.js".into(),
                imported: vec!["x".into()],
                star: false,
                whole: false,
            }],
        );
        assert!(resolve(&exports, &imports).is_empty());
    }
}
