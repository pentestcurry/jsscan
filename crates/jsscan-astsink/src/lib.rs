//! The syntactic job a matched literal performs in the JavaScript around it.
//!
//! Ported from `internal/astsink`. This is the five-bucket ladder the triage policy
//! consumes, and it is regex over a line-shaped window on purpose: it must classify the
//! same in the `no-cgo` build as in the cgo one, and a syntax tree cannot promise that.
//! The buckets are ordered by how much they say about the value:
//!
//! - `HEADER_AUTH` — assigned into `Authorization` / `X-Api-Key` / `x-amz-*` or handed to
//!   `setRequestHeader`. The value *is* a credential.
//! - `SDK_INIT` — an argument to a client constructor.
//! - `URL_PARAM` — inside a URL query or its template segment.
//! - `OBJECT_PROP` — the value of a config key; the dotted path is kept so cross-chunk
//!   joins can follow it.
//! - `BARE_LITERAL` — a standalone string. Lowest signal, and the default.
//!
//! A window that does not contain the literal classifies as bare: an unknown shape is
//! never promoted to a credential by accident.

use std::sync::OnceLock;

use regex::Regex;

pub const HEADER_AUTH: &str = "HEADER_AUTH";
pub const SDK_INIT: &str = "SDK_INIT";
pub const URL_PARAM: &str = "URL_PARAM";
pub const OBJECT_PROP: &str = "OBJECT_PROP";
pub const BARE_LITERAL: &str = "BARE_LITERAL";

/// The classified role of one literal occurrence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub sink: &'static str,
    /// The dotted config path for an object property; empty otherwise.
    pub prop_path: String,
}

impl Site {
    fn bare() -> Self {
        Self {
            sink: BARE_LITERAL,
            prop_path: String::new(),
        }
    }
}

#[allow(clippy::expect_used)]
fn header_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:authorization|x-api-key|x-amz-|setrequestheader|bearer)")
            .expect("header")
    })
}

#[allow(clippy::expect_used)]
fn sdk_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:new\s+[\w$.]+\s*\(|initializeapp\s*\(|createclient\s*\(|getstorage\s*\(|axios\.create\s*\(|firebase|stripe\s*\()",
        )
        .expect("sdk")
    })
}

#[allow(clippy::expect_used)]
fn param_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:[?&][a-z0-9_=]*(?:key|token|secret|credential|access)[a-z0-9_]*=)")
            .expect("param")
    })
}

#[allow(clippy::expect_used)]
fn prop_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([A-Za-z_$][\w$.]{0,80})$").expect("prop"))
}

/// Decide the bucket for a literal at `[start, end)` inside `line`.
///
/// Offsets are bytes, like the Go caller's, and an out-of-range or mid-character offset
/// classifies as bare rather than panicking.
pub fn classify(line: &str, start: usize, end: usize) -> Site {
    let bytes = line.as_bytes();
    if start > end || end > bytes.len() {
        return Site::bare();
    }
    let prefix = String::from_utf8_lossy(&bytes[..start]);
    let before = prefix.to_lowercase();

    if header_re().is_match(&before) {
        return Site {
            sink: HEADER_AUTH,
            prop_path: String::new(),
        };
    }
    if sdk_re().is_match(&before) {
        return Site {
            sink: SDK_INIT,
            prop_path: String::new(),
        };
    }
    if param_re().is_match(&before) {
        return Site {
            sink: URL_PARAM,
            prop_path: String::new(),
        };
    }
    // The dotted path keeps its original case: it is a key name a reader copies, and
    // `apiKey` and `apikey` are different config keys.
    if let Some(path) = prop_path(&prefix) {
        return Site {
            sink: OBJECT_PROP,
            prop_path: path,
        };
    }
    Site::bare()
}

/// Locate the first occurrence of `value` in `window` and classify it.
pub fn analyze_window(window: &str, value: &str) -> Site {
    match window.find(value) {
        Some(index) => classify(window, index, index + value.len()),
        None => Site::bare(),
    }
}

fn prop_path(before: &str) -> Option<String> {
    let tail = before.trim_end_matches([' ', '\t', '=', '"', '\'', ',', ':', '`']);
    let capture = prop_re().captures(tail)?.get(1)?.as_str().to_string();

    // A leading quote in the trimmed tail is the opening quote of a quoted key name
    // (`,"apiSecret":"` trims to `..."apiSecret`), so JSON-style config props classify
    // like bare keys do. But a bare quote is ambiguous with the previous value in an
    // array (`["one","VAL"` trims to `["one`), so the key-then-colon shape is required.
    if tail.len() > capture.len() {
        let previous = tail.as_bytes()[tail.len() - capture.len() - 1] as char;
        let quoted_key = before.ends_with(":\"") || before.ends_with(":'");
        let ok = matches!(previous, ':' | '=' | '.' | ',' | '{' | '(')
            || (matches!(previous, '"' | '\'') && quoted_key);
        if !ok {
            return None;
        }
    }
    if capture.is_empty() {
        None
    } else {
        Some(capture)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALUE: &str = "VALUE_HERE";

    fn check(line: &str) -> Site {
        let index = line.find(VALUE).expect("fixture contains the value");
        classify(line, index, index + VALUE.len())
    }

    #[test]
    fn the_five_buckets_classify_as_the_policy_expects() {
        let cases: [(&str, &str, &str); 10] = [
            (
                "header auth",
                r#"headers={Authorization:"VALUE_HERE"}"#,
                HEADER_AUTH,
            ),
            (
                "x-api-key",
                r#"opts["x-api-key"]='VALUE_HERE';"#,
                HEADER_AUTH,
            ),
            ("sdk init", "initializeApp('VALUE_HERE')", SDK_INIT),
            ("sdk new", "new AWS.SecretsManager({VALUE_HERE})", SDK_INIT),
            (
                "url param",
                r#"fetch("https://x.test/api?api_key=VALUE_HERE&page=2")"#,
                URL_PARAM,
            ),
            (
                "object prop",
                r#"const cfg={apiKey:"VALUE_HERE",region:"eu"};"#,
                OBJECT_PROP,
            ),
            (
                "quoted key",
                r#"cfg={"apiSecret":"VALUE_HERE","sendTo":"web"};"#,
                OBJECT_PROP,
            ),
            (
                "single-quoted key",
                r#"cfg={'apiSecret':'VALUE_HERE'};"#,
                OBJECT_PROP,
            ),
            (
                "dotted path",
                r#"config.auth.token="VALUE_HERE";"#,
                OBJECT_PROP,
            ),
            (
                "bare literal",
                r#"var LABELS=["one","VALUE_HERE","three"];"#,
                BARE_LITERAL,
            ),
        ];

        for (name, line, want) in cases {
            let site = check(line);
            assert_eq!(site.sink, want, "{name}: {}", site.prop_path);
            match name {
                "object prop" => assert_eq!(site.prop_path, "apiKey"),
                "quoted key" | "single-quoted key" => assert_eq!(site.prop_path, "apiSecret"),
                "dotted path" => assert_eq!(site.prop_path, "config.auth.token"),
                _ => assert!(site.prop_path.is_empty(), "{name}"),
            }
        }
    }

    #[test]
    fn a_window_without_the_value_is_bare() {
        assert_eq!(analyze_window("const x = 1;", "MISSING").sink, BARE_LITERAL);
    }

    #[test]
    fn out_of_range_offsets_are_bare_not_a_panic() {
        assert_eq!(classify("short", 10, 20).sink, BARE_LITERAL);
        assert_eq!(classify("short", 4, 2).sink, BARE_LITERAL);
    }
}
