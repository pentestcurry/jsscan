//! Module-constant propagation into template literals.
//!
//! Ported from `internal/crawl/const_prop.go`. A bundle usually builds its endpoints as
//! `` `${API_BASE}/v1/users` ``, so a route extractor sees a substitution where the
//! runtime sees a path. This pass substitutes the constants the module declares and
//! leaves everything else as `${…}`, which the template handling already renders as a
//! placeholder.
//!
//! Deliberately narrow, in three ways copied from the Go code:
//!
//! - **Endpoint-shaped values only.** A constant whose value is prose (`"loading"`) is
//!   not a base a path can be joined to, so it is not collected.
//! - **First declaration wins.** A name declared twice keeps its first value — the
//!   later one is usually inside a function body and not a module constant.
//! - **One pass.** The substitution is not repeated over its own output, so a constant
//!   whose value itself contains `${…}` cannot loop.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;

#[allow(clippy::expect_used)]
fn decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?m)(?:^|[;,{(\s])(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]{0,60})\s*=\s*["'`]([^"'`\n]{1,200})["'`]"#,
        )
        .expect("decl regex")
    })
}

#[allow(clippy::expect_used)]
fn window_assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"window\.([A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*){0,5})\s*=\s*["'`]([^"'`\n]{1,200})["'`]"#,
        )
        .expect("window assign regex")
    })
}

#[allow(clippy::expect_used)]
fn obj_prop_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"([A-Za-z_$][A-Za-z0-9_$]{0,60})\s*:\s*["'](/[^"'\n]{1,200}|https?://[^"'\n]{1,200})["']"#,
        )
        .expect("object property regex")
    })
}

#[allow(clippy::expect_used)]
fn const_prop_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\$\{\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z0-9_$]+){0,5})\s*\}")
            .expect("const prop regex")
    })
}

/// The endpoint-shaped string constants a module declares.
pub fn collect_js_constants(js: &str) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::with_capacity(8);

    let mut add = |name: &str, value: &str| {
        if name.is_empty() || value.is_empty() || value.len() > 200 {
            return;
        }
        let lower = value.to_lowercase();
        if !value.starts_with('/')
            && !lower.starts_with("http://")
            && !lower.starts_with("https://")
        {
            return;
        }
        out.entry(name.to_string())
            .or_insert_with(|| value.to_string());
    };

    for captures in decl_re().captures_iter(js).take(128) {
        if let (Some(name), Some(value)) = (captures.get(1), captures.get(2)) {
            add(name.as_str(), value.as_str());
        }
    }
    for captures in window_assign_re().captures_iter(js).take(128) {
        if let (Some(name), Some(value)) = (captures.get(1), captures.get(2)) {
            add(name.as_str(), value.as_str());
            add(last_dotted_segment(name.as_str()), value.as_str());
        }
    }
    for captures in obj_prop_re().captures_iter(js).take(128) {
        if let (Some(name), Some(value)) = (captures.get(1), captures.get(2)) {
            add(name.as_str(), value.as_str());
        }
    }

    out
}

fn last_dotted_segment(name: &str) -> &str {
    match name.rfind('.') {
        Some(index) => &name[index + 1..],
        None => name,
    }
}

/// Substitute known constants into `${…}` sites, once.
///
/// Returns `None` when nothing changed, so a caller can keep the original bytes.
pub fn propagate_constants(js: &str) -> Option<String> {
    let constants = collect_js_constants(js);
    if constants.is_empty() {
        return None;
    }

    let replaced = const_prop_re().replace_all(js, |captures: &regex::Captures| {
        let Some(name) = captures.get(1) else {
            return captures
                .get(0)
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
        };
        let name = name.as_str();
        if let Some(value) = constants.get(name) {
            return value.clone();
        }
        if let Some(value) = constants.get(last_dotted_segment(name)) {
            return value.clone();
        }
        captures
            .get(0)
            .map(|m| m.as_str().to_string())
            .unwrap_or_default()
    });

    if replaced == js {
        None
    } else {
        Some(replaced.into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_declared_constant_is_substituted() {
        let js = "const API_BASE = \"/api\";\nfetch(`${API_BASE}/v1/users`);";
        let out = propagate_constants(js).expect("changed");
        assert!(out.contains("`/api/v1/users`"), "{out}");
    }

    #[test]
    fn a_window_assignment_is_collected_under_both_names() {
        let constants = collect_js_constants("window.APP.config = \"https://api.test/v2\";");
        assert_eq!(
            constants.get("APP.config"),
            Some(&"https://api.test/v2".to_string())
        );
        assert_eq!(
            constants.get("config"),
            Some(&"https://api.test/v2".to_string())
        );
    }

    #[test]
    fn an_object_property_with_a_path_is_collected() {
        let constants = collect_js_constants("var cfg = { base: \"/api/v3\", label: \"hello\" };");
        assert_eq!(constants.get("base"), Some(&"/api/v3".to_string()));
        assert!(
            !constants.contains_key("label"),
            "a prose value is not a base a path can join to"
        );
    }

    #[test]
    fn an_unknown_identifier_stays_a_placeholder() {
        let js = "const API = \"/api\";\nfetch(`${OTHER}/x`);";
        assert!(propagate_constants(js).is_none(), "nothing to substitute");
    }

    #[test]
    fn no_constants_leaves_the_input_untouched() {
        assert!(propagate_constants("fetch(`/x/${id}`);").is_none());
    }

    #[test]
    fn substitution_is_one_pass() {
        // `${A}` inside the B declaration is substituted in the same pass, but B itself
        // was never collected — its value did not look like a path when the constants
        // were read — so `${B}` at the call site keeps its placeholder.
        let js = "const A = \"/api\";\nconst B = \"${A}/x\";\nfetch(`${B}`);";
        let out = propagate_constants(js).expect("changed");
        assert!(
            out.contains("const B = \"/api/x\";"),
            "the inner substitution runs in the same pass: {out}"
        );
        assert!(
            out.contains("fetch(`${B}`)"),
            "the replacement is not re-scanned: {out}"
        );
    }
}
