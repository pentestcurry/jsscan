//! Recovering values the bundler hid.
//!
//! Ported from `internal/secrets/decode.go`. A secret that only exists after the
//! bundler has run is invisible to a regex over the raw bytes: the value is a
//! concatenation, a list of character codes, an escape sequence or a
//! percent-encoded string.
//!
//! Every recovered string is scanned by the same patterns as the raw body, with the
//! severity capped and the description labelled, so a reader knows the value was not
//! sitting in the file as written. The values are never masked: the point of the
//! exercise is that a reader can copy one into a provider's checker.
//!
//! **Not here yet:** the raw base64-blob pass (`base64BlobPattern` /
//! `decodeBase64Text` in `secrets.go`). The four decoders below are the
//! bundler-shaped ones; the base64 pass is a separate scan of `atob()`-style config.

use std::sync::OnceLock;

use regex::Regex;

/// Bounds the literal-folding chain. A fold is one pass over the chain, so this
/// only caps how long a chain may be.
pub const MAX_DECODE_STEPS: usize = 8;
/// A decoder that produces a megabyte is not carrying a credential.
pub const MAX_DECODED_LENGTH: usize = 4096;

/// One string recovered from a body, with the technique and the line it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedBlob {
    pub text: String,
    pub label: &'static str,
    pub line: usize,
}

#[allow(clippy::expect_used)]
fn fold_chain_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // `"a" + "b" + "c"` — a key split across literals so no pattern sees it whole.
    // The chain is matched whole and the literals are read out of it, because a
    // repeated capture group keeps only the last repetition.
    RE.get_or_init(|| {
        Regex::new(r#"(?:"[^"\\\n]*"|'[^'\\\n]*')(?:\s*\+\s*(?:"[^"\\\n]*"|'[^'\\\n]*')){1,7}"#)
            .expect("fold chain regex")
    })
}

#[allow(clippy::expect_used)]
fn string_lit_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#""([^"\\\n]{1,200})"|'([^'\\\n]{1,200})'"#).expect("literal regex")
    })
}

#[allow(clippy::expect_used)]
fn char_code_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"String\.fromCharCode\(\s*((?:0[xX][0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0[xX][0-9a-fA-F]+|\d+))*)\s*\)",
        )
        .expect("charcode regex")
    })
}

#[allow(clippy::expect_used)]
fn escape_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#""[^"\n]*\\[xu][0-9a-fA-F]{2,4}[^"\n]*"|'[^'\n]*\\[xu][0-9a-fA-F]{2,4}[^'\n]*'"#,
        )
        .expect("escape regex")
    })
}

#[allow(clippy::expect_used)]
fn percent_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?:unescape|decodeURIComponent)\(\s*["']([^"'\n]{1,1000})["']\s*\)"#)
            .expect("percent regex")
    })
}

/// Recover the strings a chunk hides, up to `budget` of them.
pub fn decode_chunk(chunk: &str, line: usize, budget: usize) -> Vec<DecodedBlob> {
    let mut out = Vec::new();
    if budget == 0 {
        return out;
    }

    // A value split across literals: "AKIA" + "IOSFODNN7EXAMPLE".
    for chain in fold_chain_re().find_iter(chunk) {
        let literals: Vec<&str> = string_lit_re()
            .captures_iter(chain.as_str())
            .map(|caps| {
                caps.get(1)
                    .or_else(|| caps.get(2))
                    .map(|group| group.as_str())
                    .unwrap_or("")
            })
            .collect();
        if literals.len() < 2 {
            continue;
        }
        let folded: String = literals.concat();
        push(&mut out, folded, "decoded: folded", line, budget);
    }

    // A value as a list of character codes.
    for caps in char_code_re().captures_iter(chunk) {
        if let Some(args) = caps.get(1) {
            let decoded = decode_char_codes(args.as_str());
            if !decoded.is_empty() {
                push(&mut out, decoded, "decoded: charcode", line, budget);
            }
        }
    }

    // A value behind \xNN or \uNNNN escapes.
    for literal in escape_re().find_iter(chunk) {
        let inner = literal.as_str().trim_matches(['"', '\'']);
        let decoded = decode_escapes(inner);
        if decoded != inner {
            push(&mut out, decoded, "decoded: escape", line, budget);
        }
    }

    // A percent-encoded value.
    for caps in percent_re().captures_iter(chunk) {
        if let Some(raw) = caps.get(1) {
            if let Some(decoded) = percent_decode(raw.as_str()) {
                if decoded != raw.as_str() {
                    push(&mut out, decoded, "decoded: percent", line, budget);
                }
            }
        }
    }

    out
}

fn push(out: &mut Vec<DecodedBlob>, text: String, label: &'static str, line: usize, budget: usize) {
    if out.len() >= budget || text.is_empty() || text.len() > MAX_DECODED_LENGTH {
        return;
    }
    out.push(DecodedBlob { text, label, line });
}

/// Turn `105,102,114` into `ifr`.
fn decode_char_codes(args: &str) -> String {
    let mut out = String::new();
    for part in args.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let parsed = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X"))
        {
            u32::from_str_radix(hex, 16)
        } else {
            part.parse::<u32>()
        };
        match parsed {
            Ok(code) if code <= 0x10FFFF => match char::from_u32(code) {
                Some(ch) => out.push(ch),
                None => return String::new(),
            },
            _ => return String::new(),
        }
    }
    out
}

/// Turn the escapes in a literal into the characters they stand for. A `\xNN`
/// escape is one byte, so a multi-byte character written as several escapes comes
/// back byte for byte.
fn decode_escapes(value: &str) -> String {
    if !value.contains('\\') {
        return value.to_string();
    }
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 1 < bytes.len() {
            match bytes[index + 1] {
                b'x' if index + 3 < bytes.len() => {
                    if let Ok(byte) = u8::from_str_radix(&value[index + 2..index + 4], 16) {
                        out.push(byte);
                        index += 4;
                        continue;
                    }
                }
                b'u' if index + 5 < bytes.len() => {
                    if let Ok(code) = u32::from_str_radix(&value[index + 2..index + 6], 16) {
                        if let Some(ch) = char::from_u32(code) {
                            let mut buffer = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
                            index += 6;
                            continue;
                        }
                    }
                }
                b'n' => {
                    out.push(b'\n');
                    index += 2;
                    continue;
                }
                b'r' => {
                    out.push(b'\r');
                    index += 2;
                    continue;
                }
                b't' => {
                    out.push(b'\t');
                    index += 2;
                    continue;
                }
                b'\\' => {
                    out.push(b'\\');
                    index += 2;
                    continue;
                }
                b'\'' => {
                    out.push(b'\'');
                    index += 2;
                    continue;
                }
                b'"' => {
                    out.push(b'"');
                    index += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Go's `url.PathUnescape`. Returns `None` on a malformed escape, which the caller
/// treats as "nothing recovered".
fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let hex = &value[index + 1..index + 3];
            let byte = u8::from_str_radix(hex, 16).ok()?;
            out.push(byte);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}
