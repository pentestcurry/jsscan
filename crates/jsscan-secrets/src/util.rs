//! Small shape predicates shared by the validators.
//!
//! In Go these live in `secrets.go` next to the extraction engine. They are
//! predicates over a candidate value, so they belong with the detectors.

/// Every byte is a lowercase hex digit. Empty is false, matching the Go helper
/// (`return len(s) > 0` after the loop).
pub fn is_lower_hex(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Every byte is an ASCII letter or digit. Empty is false.
pub fn is_alphanumeric(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// Every byte is a lowercase letter or digit. Empty is false.
pub fn is_lower_alphanumeric(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
}

/// Every byte is a hex digit in either case. Empty is false.
pub fn is_hex_only(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Every byte is an ASCII letter or digit. Empty is false.
pub fn is_ascii_alnum(value: &str) -> bool {
    is_alphanumeric(value)
}

/// Every byte is alphanumeric, `-` or `_`. Empty is false.
pub fn is_alnum_dash(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Every byte is a digit. Empty is false.
pub fn all_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// The placeholder vocabulary: words that mean "put a real value here".
///
/// Transcribed from `validateNotPlaceholder`. Compared lowercase and by
/// substring, so `YOUR_API_KEY` and `my_changeme_value` both fail.
const PLACEHOLDERS: [&str; 28] = [
    "your_password",
    "your_secret",
    "your_key",
    "your_token",
    "changeme",
    "change_me",
    "replace_me",
    "replace_me",
    "xxxxxxxx",
    "********",
    "password123",
    "admin123",
    "test123",
    "secret123",
    "api_key_here",
    "insert_key_here",
    "placeholder",
    "notarealkey",
    "dummy_value",
    "sample_key",
    "example_key",
    "replace_with",
    "enter_your",
    "your_api_key",
    "default_value",
    "lorem",
    "tobereplaced",
    "insert_token_here",
];

/// False when the value names itself as a sample. Go's `validateNotPlaceholder`.
pub fn validate_not_placeholder(value: &str) -> bool {
    let lower = value.to_lowercase();
    !PLACEHOLDERS.iter().any(|word| lower.contains(word))
}

/// A name, not a literal: no digit anywhere, and either camelCase word
/// boundaries (`cryptoOptsSignJwt`) or hyphen/underscore segments
/// (`bottom-left`, `theme_primary_dark`).
pub fn is_identifier_shaped(value: &str) -> bool {
    if value.bytes().any(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let bytes = value.as_bytes();
    let camel = bytes
        .windows(2)
        .any(|pair| pair[0].is_ascii_lowercase() && pair[1].is_ascii_uppercase());
    camel || value.contains('-') || value.contains('_')
}

/// `validPasswordValue`: reject the word itself, prose, and placeholders.
pub fn valid_password_value(value: &str) -> bool {
    if value.to_lowercase().contains("password") {
        return false;
    }
    if value.contains(". ") {
        return false;
    }
    // A printf-style placeholder ("%filtered%", "%s%") or a JS call fragment
    // (").concat(encodeURIComponent(e),") is template/source text, not a secret.
    // A bare "(" or ")" is fine — real passwords carry them; only call-shaped
    // text is rejected (Go's looksLikeJSFragment mirrors this).
    if password_template(value) || looks_like_js_fragment(value) {
        return false;
    }
    validate_not_placeholder(value)
}

/// Whether the value is JavaScript source text rather than a secret: a method
/// call on a call result (`").concat("`), any `".name("` call shape, a bare
/// encoder global, or template/arrow syntax. Parens alone do not qualify —
/// `p@ss(word)` is a plausible password.
pub fn looks_like_js_fragment(value: &str) -> bool {
    if value.contains("=>") || value.contains("${") {
        return true;
    }
    for name in [
        "atob(",
        "btoa(",
        "encodeURI(",
        "encodeURIComponent(",
        "decodeURI(",
        "decodeURIComponent(",
    ] {
        if value.contains(name) {
            return true;
        }
    }
    let bytes = value.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == b')' {
            let mut j = i + 1;
            while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'.' {
                return true;
            }
        }
        if bytes[i] == b'.' {
            let mut j = i + 1;
            let start = j;
            while j < bytes.len()
                && (bytes[j] == b'_' || bytes[j] == b'$' || bytes[j].is_ascii_alphanumeric())
            {
                j += 1;
            }
            if j - start >= 2 && j < bytes.len() && bytes[j] == b'(' {
                return true;
            }
        }
    }
    false
}

/// Whether the value is entirely a `%name%` placeholder.
fn password_template(value: &str) -> bool {
    let inner = value
        .strip_prefix('%')
        .and_then(|rest| rest.strip_suffix('%'));
    match inner {
        Some(inner) => {
            !inner.is_empty()
                && inner.len() <= 32
                && !inner.contains('%')
                && !inner.contains(char::is_whitespace)
        }
        None => false,
    }
}

/// At least two of lowercase / uppercase / digit appear.
///
/// The gate that stops `account-` plus a numeric id from claiming every account
/// id in a codebase: a real Gemini key mixes its character classes.
pub fn has_mixed_character_classes(value: &str) -> bool {
    let (mut lower, mut upper, mut digit) = (false, false, false);
    for ch in value.chars() {
        match ch {
            'a'..='z' => lower = true,
            'A'..='Z' => upper = true,
            '0'..='9' => digit = true,
            _ => {}
        }
    }
    [lower, upper, digit].iter().filter(|seen| **seen).count() >= 2
}
